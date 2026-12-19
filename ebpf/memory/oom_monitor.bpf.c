#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Le contexte du tracepoint oom:mark_victim est
 * struct trace_event_raw_mark_victim (vmlinux.h) : on l'utilise directement
 * plutôt qu'une copie manuelle, CO-RE corrige les offsets selon le noyau.
 * Les tailles (total_vm, *_rss, pgtables) sont déjà en kB dans le tracepoint.
 */

struct victim_info {
  __u64 timestamp_ns;
  __u64 total_vm_kb;
  __u64 anon_rss_kb;
  __u64 file_rss_kb;
  __u64 shmem_rss_kb;
  __u64 pgtables_kb;
  __u32 uid;
  __s16 oom_score_adj;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32768);
  __type(key, __u32);
  __type(value, struct victim_info);
} oom_victims SEC(".maps");

/* kestrel_oom_kills_total */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} oom_kills_total SEC(".maps");

SEC("tp/oom/mark_victim")
int process_killed(struct trace_event_raw_mark_victim *ctx)
{
  __u32 pid = (__u32)ctx->pid;
  /* Mise à zéro complète (padding inclus) : sinon le vérificateur peut
   * refuser la lecture d'octets de pile non initialisés. */
  struct victim_info info;
  __builtin_memset(&info, 0, sizeof(info));
  info.timestamp_ns = bpf_ktime_get_ns();
  info.total_vm_kb = ctx->total_vm;
  info.anon_rss_kb = ctx->anon_rss;
  info.file_rss_kb = ctx->file_rss;
  info.shmem_rss_kb = ctx->shmem_rss;
  info.pgtables_kb = ctx->pgtables;
  info.uid = ctx->uid;
  info.oom_score_adj = ctx->oom_score_adj;

  bpf_map_update_elem(&oom_victims, &pid, &info, BPF_ANY);

  __u32 zero = 0;
  __u64 *total = bpf_map_lookup_elem(&oom_kills_total, &zero);
  if (total)
    (*total)++;
  bpf_printk("OOM victim pid=%d oom_score_adj=%d", ctx->pid,
             ctx->oom_score_adj);
  return 0;
}
