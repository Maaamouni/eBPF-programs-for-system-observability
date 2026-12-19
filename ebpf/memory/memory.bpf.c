#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Memory monitoring : récupération mémoire (reclaim).
 * Pression mémoire : la RAM n'est utilisée qu'à 60 % mais les applications
 * sont lentes, car elles doivent récupérer des pages elles-mêmes.
 *
 *  - direct reclaim : mm_vmscan_direct_reclaim_begin / _end (global)
 *  - memcg reclaim  : mm_vmscan_memcg_reclaim_begin / _end (limite cgroup)
 *
 * Les deux utilisent les mêmes formats (vmlinux.h) :
 *   begin : struct trace_event_raw_mm_vmscan_direct_reclaim_begin_template
 *           { ent; gfp_flags; memcg_id; order; }
 *   end   : struct trace_event_raw_mm_vmscan_direct_reclaim_end_template
 *           { ent; nr_reclaimed; memcg_id; }
 * (la version précédente oubliait le champ "ent" -> mauvais offsets)
 */

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define RECLAIM_DIRECT 0
#define RECLAIM_MEMCG  1

struct reclaim_info {
  __u64 count;            // nombre de reclaims terminés
  __u64 duration_ns;      // durée cumulée
  __u64 pages_reclaimed;  // pages récupérées cumulées
};

/* tid -> timestamp de début. La valeur est un __u64 : avant, la map
 * déclarait struct reclaim_info (32 octets) mais on y écrivait un __u64
 * (8 octets) -> rejet par le vérificateur.
 */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10240);
  __type(key, __u32);
  __type(value, __u64);
} direct_start SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10240);
  __type(key, __u32);
  __type(value, __u64);
} memcg_start SEC(".maps");

/* Statistiques agrégées : [0] = direct, [1] = memcg */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, struct reclaim_info);
} reclaim_stats SEC(".maps");

static __always_inline void on_begin(void *start_map)
{
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u64 ts = bpf_ktime_get_ns();
  bpf_map_update_elem(start_map, &tid, &ts, BPF_ANY);
}

static __always_inline void on_end(void *start_map, __u32 kind, __u64 nr_reclaimed)
{
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u64 *start = bpf_map_lookup_elem(start_map, &tid);
  if (!start)
    return;

  __u64 duration = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(start_map, &tid);

  struct reclaim_info *info = bpf_map_lookup_elem(&reclaim_stats, &kind);
  if (info) {
    info->count++;
    info->duration_ns += duration;
    info->pages_reclaimed += nr_reclaimed;
  }
}

SEC("tp/vmscan/mm_vmscan_direct_reclaim_begin")
int direct_reclaim_begin(struct trace_event_raw_mm_vmscan_direct_reclaim_begin_template *ctx)
{
  on_begin(&direct_start);
  return 0;
}

SEC("tp/vmscan/mm_vmscan_direct_reclaim_end")
int direct_reclaim_end(struct trace_event_raw_mm_vmscan_direct_reclaim_end_template *ctx)
{
  on_end(&direct_start, RECLAIM_DIRECT, ctx->nr_reclaimed);
  return 0;
}

SEC("tp/vmscan/mm_vmscan_memcg_reclaim_begin")
int memcg_reclaim_begin(struct trace_event_raw_mm_vmscan_direct_reclaim_begin_template *ctx)
{
  on_begin(&memcg_start);
  return 0;
}

SEC("tp/vmscan/mm_vmscan_memcg_reclaim_end")
int memcg_reclaim_end(struct trace_event_raw_mm_vmscan_direct_reclaim_end_template *ctx)
{
  on_end(&memcg_start, RECLAIM_MEMCG, ctx->nr_reclaimed);
  return 0;
}
