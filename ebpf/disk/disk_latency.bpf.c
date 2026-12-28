#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Disk I/O : latence, nombre de requêtes et erreurs.
 *
 * block_rq_issue    -> la requête est envoyée au périphérique : on enregistre t0
 * block_rq_complete -> le périphérique a terminé : latence = now - t0
 * block_rq_error    -> la requête a échoué : compteur par statut blk_status_t
 *
 * Tous les compteurs sont PERCPU : le lecteur en espace utilisateur doit
 * additionner les valeurs de tous les CPU.
 */

#define BLK_STATUS_MAX 256
#define REQ_OP_BITS_MASK 0xff /* REQ_OP_MASK dans le noyau (non exporté par vmlinux.h) */
#define MAX_SLOTS 32          /* buckets log2 en microsecondes : [2^i, 2^(i+1)[ */

/* Index des opérations dans les maps */
#define OP_READ  0
#define OP_WRITE 1
#define OP_OTHER 2
#define OP_MAX   3

/* request pointer -> timestamp d'émission (ns) */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10240);
  __type(key, __u64);
  __type(value, __u64);
} start_times SEC(".maps");

/* kestrel_disk_io_requests_total{op} */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, OP_MAX);
  __type(key, __u32);
  __type(value, __u64);
} disk_io_requests SEC(".maps");

/* Somme des latences en ns par op (pour calculer la moyenne). */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, OP_MAX);
  __type(key, __u32);
  __type(value, __u64);
} disk_io_latency_sum_ns SEC(".maps");

/* Histogramme log2 de latence (us) : clé = op * MAX_SLOTS + slot */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, OP_MAX * MAX_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} disk_io_latency_hist SEC(".maps");

/* blk_status_t est un code sur 8 bits. On garde la valeur brute comme clé
 * pour compter aussi les statuts ajoutés par des noyaux plus récents.
 */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, BLK_STATUS_MAX);
  __type(key, __u32);
  __type(value, __u64);
} disk_io_errors_by_status SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} disk_io_errors_total SEC(".maps");

static __always_inline void incr(void *map, __u32 key, __u64 val)
{
  __u64 *v = bpf_map_lookup_elem(map, &key);
  if (v)
    *v += val;
}

/* log2 entier sans boucle (accepté par le vérificateur). */
static __always_inline __u32 log2_u64(__u64 v)
{
  __u32 r = 0, shift;
  shift = (v > 0xFFFFFFFF) << 5; v >>= shift; r |= shift;
  shift = (v > 0xFFFF) << 4;     v >>= shift; r |= shift;
  shift = (v > 0xFF) << 3;       v >>= shift; r |= shift;
  shift = (v > 0xF) << 2;        v >>= shift; r |= shift;
  shift = (v > 0x3) << 1;        v >>= shift; r |= shift;
  r |= (v >> 1);
  return r;
}

static __always_inline __u32 op_index(struct request *rq)
{
  __u32 op = rq->cmd_flags & REQ_OP_BITS_MASK;
  if (op == REQ_OP_READ)
    return OP_READ;
  if (op == REQ_OP_WRITE)
    return OP_WRITE;
  return OP_OTHER;
}

/* tp_btf (et non "tp/") : BPF_PROG attend les arguments bruts du tracepoint,
 * ce qui donne directement le pointeur struct request *.
 */
SEC("tp_btf/block_rq_issue")
int BPF_PROG(disk_start, struct request *rq)
{
  __u64 key = (__u64)rq;
  __u64 ts = bpf_ktime_get_ns();

  bpf_map_update_elem(&start_times, &key, &ts, BPF_ANY);
  return 0;
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(disk_end, struct request *rq, blk_status_t error, unsigned int nr_bytes)
{
  /* Le noyau peut terminer une requête en plusieurs morceaux : on attend le
   * dernier, sinon une seule requête serait comptée plusieurs fois. */
  if (nr_bytes < rq->__data_len)
    return 0;

  __u64 key = (__u64)rq;
  __u32 op = op_index(rq);

  incr(&disk_io_requests, op, 1);

  __u64 *start = bpf_map_lookup_elem(&start_times, &key);
  if (!start)
    return 0; /* requête émise avant le chargement du programme */

  __u64 delta_ns = bpf_ktime_get_ns() - *start;
  /* Toujours supprimer l'entrée, quelle que soit l'opération, sinon la map
   * se remplit et plus aucune latence n'est mesurée.
   */
  bpf_map_delete_elem(&start_times, &key);

  incr(&disk_io_latency_sum_ns, op, delta_ns);

  __u32 slot = log2_u64(delta_ns / 1000);
  if (slot >= MAX_SLOTS)
    slot = MAX_SLOTS - 1;
  incr(&disk_io_latency_hist, op * MAX_SLOTS + slot, 1);
  return 0;
}

SEC("tp_btf/block_rq_error")
int BPF_PROG(disk_error, struct request *rq, blk_status_t error, unsigned int nr_bytes)
{
  /* BLK_STS_OK vaut zéro : on l'ignore par précaution. */
  __u32 status = (__u32)error;
  if (status == 0 || status >= BLK_STATUS_MAX)
    return 0;

  incr(&disk_io_errors_by_status, status, 1);
  incr(&disk_io_errors_total, 0, 1);
  return 0;
}
