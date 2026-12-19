# Kestrel : observabilité Linux avec eBPF

Kestrel mesure **pourquoi** une machine ralentit (CPU, mémoire, disque, réseau)
à partir d'événements du noyau capturés par eBPF. Un agent Rust expose les
métriques en format Prometheus, Grafana les affiche.

> Les diagrammes sont en Mermaid : ils s'affichent sur GitHub/GitLab et dans
> VS Code (extension *Markdown Preview Mermaid Support*).

---

## 1. Vue d'ensemble

```mermaid
flowchart LR
    subgraph K["Noyau Linux"]
        TP1["tracepoints sched"]
        TP2["tracepoints block"]
        TP3["tracepoints vmscan / oom"]
        TP4["tracepoint tcp"]
        PROCFS["/proc/stat<br/>/proc/meminfo<br/>/proc/pressure/memory"]
    end

    subgraph B["Programmes eBPF (C, ebpf/)"]
        CPU["cpu.bpf.c<br/>cpu_usage.bpf.c"]
        DISK["disk_latency.bpf.c"]
        MEM["memory.bpf.c<br/>oom_monitor.bpf.c"]
        NET["network.bpf.c"]
        MAPS[("BPF maps<br/>HASH / PERCPU_ARRAY")]
    end

    subgraph A["Agent Rust (agent/)"]
        COL["collectors/<br/>cpu.rs, memory.rs"]
        REG["metrics/registry.rs<br/>(Gauges Prometheus)"]
        HTTP["axum :9100 /metrics"]
    end

    subgraph M["Monitoring (docker-compose)"]
        PROM["Prometheus :9090"]
        AM["Alertmanager :9093"]
        GRAF["Grafana :3000"]
    end

    TP1 --> CPU
    TP2 --> DISK
    TP3 --> MEM
    TP4 --> NET
    CPU & DISK & MEM & NET --> MAPS
    MAPS -. "pas encore lu (à faire)" .-> COL
    PROCFS --> COL
    COL --> REG --> HTTP
    PROM -- "scrape 5s<br/>host.docker.internal:9100" --> HTTP
    PROM --> AM
    GRAF --> PROM
```

**Point clé :** aujourd'hui, l'agent Rust ne lit que `/proc`. Les programmes
eBPF compilent et remplissent leurs maps, mais **aucun code ne les charge ni
ne lit leurs maps depuis Rust**. C'est le principal chantier restant (§5).

---

## 2. Le chemin d'un événement (du noyau à Grafana)

```mermaid
sequenceDiagram
    autonumber
    participant K as Noyau
    participant E as Programme eBPF
    participant Map as BPF map
    participant A as Agent Rust
    participant P as Prometheus
    participant G as Grafana

    K->>E: tracepoint déclenché (ex : block_rq_complete)
    E->>Map: mise à jour du compteur / histogramme (per-CPU)
    loop toutes les 2 s
        A->>Map: lecture + somme des valeurs de tous les CPU
        A->>A: mise à jour des Gauges / Counters
    end
    loop toutes les 5 s
        P->>A: GET /metrics
        A-->>P: texte Prometheus
    end
    G->>P: requête PromQL
    P-->>G: séries temporelles
```

---

## 3. Les modules eBPF

### 3.1 CPU : latence d'ordonnancement (`ebpf/cpu/cpu.bpf.c`)

Temps entre « la tâche est prête » et « la tâche tourne sur un CPU ».
Une latence élevée et régulière = **contention CPU**.

```mermaid
stateDiagram-v2
    [*] --> Endormie
    Endormie --> Runnable: sched_wakeup / sched_wakeup_new<br/>t0 = now
    Running --> Runnable: sched_switch (préemptée,<br/>prev->__state = RUNNING)<br/>t0 = now
    Runnable --> Running: sched_switch (next_pid)<br/>latence = now - t0
    Running --> Endormie: sched_switch (prev->__state ≠ RUNNING)
```

| Map | Type | Contenu |
|---|---|---|
| `wakeup_times` | HASH tid → u64 | timestamp du passage en Runnable |
| `runq_latency_hist` | PERCPU_ARRAY[32] | histogramme log2 en µs |

### 3.2 CPU : durée de vie d'un processus (`ebpf/cpu/cpu_usage.bpf.c`)

```mermaid
flowchart LR
    A["sched_process_exec<br/>start_times[pid] = now"] --> B["sched_process_exit"]
    B --> C["wall = now - start<br/>(temps réel écoulé)"]
    B --> D["cpu = task->se.sum_exec_runtime<br/>(temps réellement passé sur CPU)"]
    C & D --> E["bpf_printk (trace_pipe)"]
```

### 3.3 Disque : latence, requêtes, erreurs (`ebpf/disk/disk_latency.bpf.c`)

```mermaid
flowchart TB
    I["tp_btf/block_rq_issue<br/>start_times[rq] = now"] --> C
    C["tp_btf/block_rq_complete"] --> R["disk_io_requests[op] += 1"]
    C --> L{"start_times[rq]<br/>existe ?"}
    L -- non --> X["fin (requête antérieure au chargement)"]
    L -- oui --> D["delta = now - start<br/>delete start_times[rq]"]
    D --> S["disk_io_latency_sum_ns[op] += delta"]
    D --> H["disk_io_latency_hist[op*32 + log2(µs)] += 1"]
    E["tp_btf/block_rq_error"] --> E1["disk_io_errors_by_status[status] += 1"]
    E --> E2["disk_io_errors_total += 1"]
```

`op` : 0 = read, 1 = write, 2 = autre (flush, discard…).

### 3.4 Mémoire : reclaim et OOM (`ebpf/memory/`)

```mermaid
flowchart LR
    subgraph reclaim["memory.bpf.c"]
        DB["mm_vmscan_direct_reclaim_begin"] --> DS[("direct_start[tid]")]
        DE["mm_vmscan_direct_reclaim_end"] --> DS
        MB["mm_vmscan_memcg_reclaim_begin"] --> MS[("memcg_start[tid]")]
        ME["mm_vmscan_memcg_reclaim_end"] --> MS
        DS & MS --> ST[("reclaim_stats[0|1]<br/>count, duration_ns,<br/>pages_reclaimed")]
    end
    subgraph oom["oom_monitor.bpf.c"]
        OV["oom/mark_victim"] --> V[("oom_victims[pid]<br/>rss, vm, uid, score")]
        OV --> T[("oom_kills_total")]
    end
```

### 3.5 Réseau : retransmissions TCP (`ebpf/network/network.bpf.c`)

```mermaid
flowchart LR
    R["tcp/tcp_retransmit_skb"] --> G[("tcp_retransmission<br/>PERCPU_ARRAY[1]")]
    R --> P[("tcp_retransmission_by_port<br/>PERCPU_HASH dport → u64")]
```

### Pourquoi des maps PERCPU ?

```mermaid
flowchart LR
    c0["CPU 0 : 12"] --> S["Agent : somme = 12 + 7 + 0 + 3 = 22"]
    c1["CPU 1 : 7"] --> S
    c2["CPU 2 : 0"] --> S
    c3["CPU 3 : 3"] --> S
```

Chaque CPU incrémente sa propre copie : pas de verrou ni de course entre CPU.
En contrepartie, l'espace utilisateur doit **additionner** toutes les copies.

---

## 4. Métriques exposées aujourd'hui (`/metrics`)

| Métrique | Source | Type |
|---|---|---|
| `kestrel_memory_available_kilobytes` | `/proc/meminfo` | gauge |
| `kestrel_memory_psi_some_avg10` | `/proc/pressure/memory` | gauge |
| `kestrel_memory_psi_full_avg10` | `/proc/pressure/memory` | gauge |
| `kestrel_cpu_usage_percent` | `/proc/stat` (delta entre 2 lectures) | gauge |
| `kestrel_cpu_cores` | `/proc/stat` | gauge |

---

## 5. Avancement et reste à faire

```mermaid
pie showData
    title Avancement par brique (nb d'éléments)
    "Fait et exposé dans /metrics" : 5
    "eBPF écrit, pas encore lu par l'agent" : 6
    "Pas commencé" : 7
```

| Brique | État | Reste à faire |
|---|---|---|
| eBPF CPU runqlat | ✅ compile | lire `runq_latency_hist` → histogramme Prometheus |
| eBPF CPU usage | ✅ compile | remplacer `bpf_printk` par ring buffer / map |
| eBPF disque | ✅ compile | exposer `kestrel_disk_io_latency_*`, `_requests_total`, `_errors_total` |
| eBPF mémoire reclaim | ✅ compile | exposer `reclaim_stats` |
| eBPF OOM | ✅ compile | ring buffer pour les victimes (comm, pid) ; nettoyer `oom_victims` |
| eBPF réseau | ✅ compile | exposer `tcp_retransmission(_by_port)` |
| **Chargeur eBPF dans l'agent** | ❌ | ajouter `libbpf-rs` (ou `aya`), charger les `.bpf.o`, lire les maps per-CPU |
| Collecteur réseau `/sys/class/net` | ❌ | `network.rs` est vide : RX/TX bytes |
| Débit disque `/proc/diskstats` | ❌ | collecteur Rust |
| Règles d'alerte | ❌ | `moniroting/prometheus/rules/alerts.yml` est vide |
| Alertmanager | ⚠️ | receiver `default` sans destination (mail, Slack…) |
| Dashboards Grafana | ❌ | seule la datasource est provisionnée |
| Tests de charge | ❌ | scripts `stress-ng`, `fio`, `tc netem` (README §test) |

### Plan proposé

```mermaid
gantt
    dateFormat YYYY-MM-DD
    title Feuille de route suggérée
    section Agent
    Chargeur libbpf-rs + lecture maps per-CPU :a1, 2026-12-21, 4d
    Exposer disque + réseau eBPF          :a2, after a1, 2d
    Exposer CPU runqlat + reclaim + OOM   :a3, after a2, 2d
    Collecteur /sys/class/net             :a4, 2026-12-21, 1d
    section Monitoring
    Règles d'alerte                       :m1, after a2, 1d
    Dashboard Grafana provisionné         :m2, after a3, 2d
    section Validation
    Scripts stress (CPU, mem, fio, netem) :v1, after a3, 2d
```

---

## 6. Compiler et tester

```bash
# eBPF (génère include/vmlinux.h puis tous les .bpf.o)
cd ebpf
make
sudo make verify                 # passe chaque objet au vérificateur du noyau
make run P=disk/disk_latency     # ecc + ecli run
sudo cat /sys/kernel/debug/tracing/trace_pipe   # sortie des bpf_printk

# Agent
cd agent
cargo test
cargo run                        # http://localhost:9100/metrics

# Stack de monitoring
docker compose up -d             # Prometheus :9090, Grafana :3000 (admin/admin)
```

---

## 7. Bugs corrigés (décembre 2026)

| Fichier | Problème | Correction |
|---|---|---|
| `agent/src/collectors/cpu.rs` | fonction vide → **l'agent ne compilait pas** | parse `/proc/stat`, usage % par delta, test unitaire |
| `agent/src/collectors/memory.rs` | sans PSI, toute la collecte échouait (même MemAvailable) | PSI optionnel |
| `disk_latency.bpf.c` | `SEC("tp/...")` + `BPF_PROG` : `rq` lu à un mauvais endroit | `tp_btf/...` |
| `disk_latency.bpf.c` | lectures filtrées avant `delete` → `start_times` se remplissait (fuite) puis plus aucune mesure | suppression systématique, compteurs par op |
| `disk_latency.bpf.c` | latence calculée puis jetée | somme + histogramme log2 |
| `disk_latency.bpf.c` | `block_rq_insert` ignore les requêtes qui ne passent pas par l'ordonnanceur (NVMe) | `block_rq_issue` |
| `memory.bpf.c` | map déclarée avec `struct reclaim_info` (32 o) mais on y écrivait un `u64` → rejet du vérificateur | maps de timestamps `u64` + map de stats séparée |
| `memory.bpf.c` | structs de contexte sans `trace_entry` → offsets faux ; `%%llu` | structs `vmlinux.h` ; global + memcg reclaim |
| `oom_monitor.bpf.c`, `network.bpf.c`, `cpu.bpf.c` | structs de contexte recopiées à la main | structs `trace_event_raw_*` de `vmlinux.h` (CO-RE) |
| `network.bpf.c` | course `BPF_NOEXIST` entre CPU → événement perdu | relookup si l'insertion échoue |
| `cpu.bpf.c` | tâches préemptées et `wakeup_new` ignorées ; latence seulement imprimée | gérés ; histogramme |
| `cpu_usage.bpf.c` | « Time in cpu » était en fait le temps réel écoulé | ajout du vrai temps CPU (`sum_exec_runtime`) |
| `.gitignore` | `*.json` ignorait aussi les futurs dashboards Grafana | limité aux artefacts eBPF |
| `ebpf/Makefile` | supprimé (l'ancien était cassé) | nouveau Makefile : build, verify, ecc, run |
