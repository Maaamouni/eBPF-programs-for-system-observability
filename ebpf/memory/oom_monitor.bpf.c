#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*  /sys/kernel/tracing/events/oom/mark_victim/format on the target kernel
 * if its tracepoint fields differ.
 */
struct oom_mark_victim_ctx {
  struct trace_entry ent;
  int pid;
  __u32 __data_loc_comm;
  unsigned long total_vm;
  unsigned long anon_rss;
  unsigned long file_rss;
  unsigned long shmem_rss;
  __u32 uid;
  unsigned long pgtables;
  short oom_score_adj;
  char __data[0];
};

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

SEC("tp/oom/mark_victim")
int process_killed(struct oom_mark_victim_ctx *ctx)
{
  __u32 pid = (__u32)ctx->pid;
  struct victim_info info = {
    .timestamp_ns = bpf_ktime_get_ns(),
    .total_vm_kb = ctx->total_vm,
    .anon_rss_kb = ctx->anon_rss,
    .file_rss_kb = ctx->file_rss,
    .shmem_rss_kb = ctx->shmem_rss,
    .pgtables_kb = ctx->pgtables,
    .uid = ctx->uid,
    .oom_score_adj = ctx->oom_score_adj,
  };

  bpf_map_update_elem(&oom_victims, &pid, &info, BPF_ANY);
  bpf_printk("OOM victim pid=%d oom_score_adj=%d", ctx->pid,
             ctx->oom_score_adj);
  return 0;
}
