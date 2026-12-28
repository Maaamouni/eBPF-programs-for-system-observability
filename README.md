# Kestrel

**Observabilité Linux avec eBPF : comprendre pourquoi une machine ralentit, pas seulement constater qu'elle ralentit.**

Les outils classiques disent « le CPU est à 90 % ». Kestrel mesure, directement
dans le noyau, ce que cela provoque : combien de temps les tâches attendent un
CPU, combien de temps dure chaque requête disque, quand la mémoire manque et
quand TCP doit renvoyer des paquets.

Des programmes eBPF écrits en C collectent les événements du noyau, un agent
Rust les transforme en métriques Prometheus, et Grafana les affiche.

![Dashboard Grafana de Kestrel](docs/images/dashboard.png)

<sub>Capture faite dans une machine virtuelle de test, sous charge provoquée.</sub>

## Sommaire

- [Ce que Kestrel mesure](#ce-que-kestrel-mesure)
- [Architecture](#architecture)
- [Prérequis](#prérequis)
- [Démarrage rapide](#démarrage-rapide)
- [Tester avec de vrais problèmes](#tester-avec-de-vrais-problèmes)
- [Alertes](#alertes)
- [Configuration](#configuration)
- [Dépannage](#dépannage)
- [Développement](#développement)
- [Limites actuelles](#limites-actuelles)
- [Documentation](#documentation)

## Ce que Kestrel mesure

| Domaine | Question | Mesures eBPF | Mesures `/proc` |
|---|---|---|---|
| **CPU** | Les tâches attendent-elles un CPU ? | attente avant exécution | utilisation, pression (PSI) |
| **Processus** | Qui naît, qui meurt, à quel rythme ? | lancements, fins, durée de vie, temps CPU | |
| **Mémoire** | Le noyau manque-t-il de mémoire ? | récupération de pages, OOM kills | mémoire disponible, swap, PSI |
| **Disque** | Le disque est-il la cause de la lenteur ? | latence par requête, nombre de requêtes, erreurs | débit, occupation, PSI |
| **Réseau** | Des paquets se perdent-ils ? | retransmissions TCP, au total et par port | débit, erreurs, paquets perdus |

La liste complète des métriques est dans
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#4-métriques-exposées-metrics).

## Architecture

```mermaid
flowchart LR
    K["Noyau Linux<br/>tracepoints"] --> E["6 programmes eBPF<br/>(C)"]
    E --> M[("Maps eBPF")]
    M -- "toutes les 2 s" --> A["Agent Rust<br/>:9100/metrics"]
    F["/proc"] --> A
    A -- "toutes les 5 s" --> P["Prometheus<br/>:9090"]
    P --> G["Grafana<br/>:3000"]
    P --> L["Alertmanager<br/>:9093"]
```

1. Un événement se produit dans le noyau, par exemple la fin d'une requête disque.
2. Le programme eBPF attaché à cet événement met à jour un compteur ou un
   histogramme dans une map, sans quitter le noyau.
3. L'agent lit les maps et publie les valeurs sur `/metrics`.
4. Prometheus les enregistre et évalue les alertes. Grafana les affiche.

L'agent tourne directement sur la machine. Prometheus, Grafana et Alertmanager
tournent dans Docker.

## Prérequis

- **Linux avec BTF**, c'est-à-dire que `/sys/kernel/btf/vmlinux` existe. Projet
  testé sur le noyau 7.2 (x86_64) ; les autres versions n'ont pas été testées.
- **Droits root** pour charger les programmes eBPF.
- **Rust 1.89 ou plus récent** ([rustup.rs](https://rustup.rs)).
- **Docker** avec le plugin Compose.
- Les paquets de compilation, sur Debian ou Kali :

```bash
sudo apt install git build-essential pkgconf clang llvm libbpf-dev libelf-dev zlib1g-dev bpftool
```

Pour les scripts de test, ajouter `stress-ng`, `iproute2`, `curl` et `python3`.

## Démarrage rapide

**1. Récupérer le projet**

```bash
git clone https://github.com/Maaamouni/eBPF-programs-for-system-observability.git kestrel
cd kestrel
```

**2. Compiler les programmes eBPF et l'agent**

```bash
make -C ebpf
(cd agent && cargo build --release)
```

La première commande génère aussi `ebpf/include/vmlinux.h` à partir du noyau de
la machine.

**3. Lancer l'agent**

```bash
sudo ./agent/target/release/ebpf
```

Il affiche `Kestrel listening on port 9100` et reste au premier plan.
`Ctrl+C` l'arrête et détache les programmes eBPF.

**4. Vérifier, dans un autre terminal**

```bash
curl -s http://localhost:9100/metrics | grep '^kestrel_ebpf_program_loaded'
```

Les six programmes doivent valoir `1`.

**5. Lancer le monitoring, depuis la racine du projet**

```bash
docker compose up -d
```

| Service | Adresse |
|---|---|
| Grafana | <http://localhost:3000> (`admin` / `admin`) |
| Prometheus | <http://localhost:9090> |
| Alertmanager | <http://localhost:9093> |
| Agent | <http://localhost:9100/metrics> |

Dans Grafana, ouvrir le dashboard **« Kestrel : pourquoi la machine ralentit »**.
La source de données et le dashboard sont déjà configurés.

**Arrêter le monitoring :** `docker compose down`. Les données enregistrées sont
conservées ; `docker compose down -v` les supprime.

> [!WARNING]
> Les ports sont ouverts sur toutes les interfaces réseau, `/metrics` n'a pas
> d'authentification et le mot de passe Grafana est celui par défaut. Ne pas
> exposer cette configuration sur Internet.

## Tester avec de vrais problèmes

Avec l'agent lancé en root, provoquer un problème et regarder le dashboard réagir :

| Commande | Ce qui doit bouger |
|---|---|
| `tests/stress.sh cpu` | attente avant d'obtenir un CPU, pression CPU |
| `tests/stress.sh memory` | récupération mémoire, OOM kills |
| `tests/stress.sh disk` | latence, requêtes et débit disque |
| `tests/stress.sh process` | processus lancés et terminés |
| `tests/tcp_retransmit.sh` | retransmissions TCP |

`stress.sh` dure 60 secondes par défaut ; ajouter une durée pour la changer
(`tests/stress.sh cpu 20`). Le test mémoire est limité à 200 Mo dans son propre
cgroup, et le test réseau perd des paquets dans un réseau isolé. Les tests CPU,
disque et processus chargent réellement la machine.

## Alertes

Neuf alertes sont définies dans
[`moniroting/prometheus/rules/alerts.yml`](moniroting/prometheus/rules/alerts.yml) :

| Domaine | Alertes |
|---|---|
| Agent | agent injoignable, programme eBPF non chargé |
| CPU | contention CPU |
| Mémoire | mémoire basse, pression mémoire, OOM kill |
| Disque | latence élevée, erreurs d'E/S |
| Réseau | trop de retransmissions TCP |

Les seuils sont des points de départ, à ajuster selon la machine. Aucune
notification n'est envoyée pour l'instant : les alertes se consultent dans
Alertmanager. Pour les recevoir par mail ou Slack, compléter
[`alertmanager.yml`](moniroting/alertmanager/alertmanager.yml).

## Configuration

| Réglage | Où |
|---|---|
| Dossier des programmes eBPF compilés | variable `KESTREL_EBPF_DIR` (par défaut : le dossier `ebpf/` du projet) |
| Fréquence de collecte par Prometheus | `moniroting/prometheus/prometheus.yml` |
| Seuils d'alerte | `moniroting/prometheus/rules/alerts.yml` |
| Identifiants Grafana | `docker-compose.yml` |

`sudo` ne transmet pas les variables d'environnement par défaut. Il faut donc
écrire la variable après `sudo` :

```bash
sudo KESTREL_EBPF_DIR=/chemin/vers/ebpf ./agent/target/release/ebpf
```

## Dépannage

| Symptôme | Cause probable et solution |
|---|---|
| `eBPF program … disabled (root required?)` | Agent lancé sans `sudo`, ou programme refusé par le noyau. L'agent continue avec les métriques `/proc`. |
| `… not found, run make in ebpf/` | Programmes eBPF non compilés : `make -C ebpf`. |
| Dashboard vide | Vérifier que l'agent tourne, puis que la cible `kestrel-ebpf-agent` est `UP` sur <http://localhost:9090/targets>. Si l'agent répond en local mais que la cible est `DOWN`, un pare-feu bloque peut-être Docker vers le port 9100. |
| L'agent s'arrête avec `Address already in use` | Le port 9100 est déjà pris, souvent par `node_exporter` ou un autre agent Kestrel. |
| Erreur de compilation eBPF après un changement de noyau | Régénérer les types : `rm ebpf/include/vmlinux.h && make -C ebpf`. |

## Développement

```text
.
├── agent/               agent Rust : chargement eBPF, collecte, /metrics
│   └── src/
│       ├── ebpf.rs      chargement des programmes et lecture des maps
│       ├── collectors/  un fichier par domaine
│       └── metrics/     métriques Prometheus
├── ebpf/                programmes eBPF en C : cpu, disk, memory, network
├── moniroting/          configuration Prometheus, Alertmanager et Grafana
├── tests/               scripts qui provoquent des problèmes
├── docs/                documentation
└── docker-compose.yml
```

```bash
(cd agent && cargo test)      # tests unitaires, sans root
sudo make -C ebpf verify      # fait valider chaque programme par le noyau
```

**Ajouter une métrique eBPF :** écrire le programme dans `ebpf/<domaine>/`, lire
sa map dans `agent/src/collectors/`, déclarer la métrique dans
`agent/src/metrics/registry.rs`, puis l'activer dans `agent/src/main.rs`.

## Limites actuelles

- Alertmanager n'a pas encore de destination de notification.
- L'agent se lance à la main : il n'y a pas encore de service systemd.
- Testé sur une seule version de noyau et une seule architecture (x86_64).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) : diagrammes, maps, métriques et bugs corrigés
- [docs/Kestrel.pdf](docs/Kestrel.pdf) : guide illustré de 20 pages, du code machine au dashboard
- [docs/NOTES.md](docs/NOTES.md) : notes de travail et d'apprentissage
