ce tracepoint utilise dans disk I/O donne des informations sur disk I/O request.

## Usage de struct request.

Chaque Disk I/O request a une structure de donne dans le kernel nomme: *struct request*
C-a-d: Linux presente Disk I/O requests par *struct request*

```
BPF_MAP_TYPE_HASH : stockage de timestamp dans le kernel.
```

## Maps et métriques visées

| Métrique Prometheus visée | Map eBPF | Clé |
|---|---|---|
| `kestrel_disk_io_latency_microseconds` (histogramme) | `disk_io_latency_hist` | `op * 32 + log2(µs)` |
| `kestrel_disk_io_latency_seconds_sum` | `disk_io_latency_sum_ns` | `op` |
| `kestrel_disk_io_requests_total{op}` | `disk_io_requests` | `op` (0 read, 1 write, 2 autre) |
| `kestrel_disk_io_errors_total{status}` | `disk_io_errors_by_status` / `disk_io_errors_total` | statut `blk_status_t` |

Le début de la mesure se fait sur `block_rq_issue` (envoi au périphérique)
et non `block_rq_insert`, qui n'est pas émis pour les requêtes qui ne
passent pas par l'ordonnanceur d'E/S (cas courant en NVMe). L'entrée de
`start_times` est supprimée pour **toutes** les requêtes terminées, sinon la
map se remplit et plus aucune latence n'est mesurée.

## Comptage des erreurs par statut

Le programme `disk_error` s'attache au tracepoint BTF `block_rq_error` et
compte chaque erreur dans deux maps eBPF :

- `disk_io_errors_by_status` : compteur indexé par la valeur numérique brute
  de `blk_status_t` (plage 0–255). Les statuts ne sont pas codés en dur, ce
  qui permet aussi de conserver les valeurs inconnues d'un noyau plus récent.
- `disk_io_errors_total` : compteur global, égal à la somme des statuts
  d'erreur comptés.

Les deux maps sont de type `PERCPU_ARRAY` ; le programme augmente localement
les compteurs du CPU courant, et le lecteur en espace utilisateur devra sommer
les valeurs de tous les CPU. Le statut zéro (`BLK_STS_OK`) est ignoré.

Le collecteur Rust actuel ne charge pas encore le programme eBPF et ne lit pas
ces maps. Les compteurs sont donc disponibles dans le programme, mais ne sont
pas encore exposés dans `/metrics`.
