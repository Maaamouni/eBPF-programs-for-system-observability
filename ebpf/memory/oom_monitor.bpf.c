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
  __u32 pid;
  __u32 uid;
  __s16 oom_score_adj;
  char comm[16];
};

/* File d'événements lue par l'agent. Contrairement à une HASH, une entrée lue
 * libère sa place : rien ne s'accumule. */
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 64 * 1024);
} oom_events SEC(".maps");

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
  /* Mise à zéro complète (padding inclus) : sinon on enverrait à l'agent des
   * octets de pile non initialisés. */
  struct victim_info info;
  __builtin_memset(&info, 0, sizeof(info));
  info.pid = (__u32)ctx->pid;
  info.timestamp_ns = bpf_ktime_get_ns();
  info.total_vm_kb = ctx->total_vm;
  info.anon_rss_kb = ctx->anon_rss;
  info.file_rss_kb = ctx->file_rss;
  info.shmem_rss_kb = ctx->shmem_rss;
  info.pgtables_kb = ctx->pgtables;
  info.uid = ctx->uid;
  info.oom_score_adj = ctx->oom_score_adj;

  /* comm est une chaîne dynamique : __data_loc donne son offset (16 bits bas) */
  bpf_probe_read_kernel_str(info.comm, sizeof(info.comm),
                            (void *)ctx + (ctx->__data_loc_comm & 0xffff));

  bpf_ringbuf_output(&oom_events, &info, sizeof(info), 0);

  __u32 zero = 0;
  __u64 *total = bpf_map_lookup_elem(&oom_kills_total, &zero);
  if (total)
    (*total)++;
  return 0;
}
