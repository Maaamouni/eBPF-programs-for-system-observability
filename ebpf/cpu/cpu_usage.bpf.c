//cpu time per process
// run -> kill
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32768);
  __type(key, __u32);
  __type(value, __u64);
} start_times SEC(".maps");

SEC("tp/sched/sched_process_exec")
int process_debut(struct trace_event_raw_sched_process_exec *ctx){
  __u32 pid = ctx->pid;
  __u64 timestamp = bpf_ktime_get_ns();

  bpf_map_update_elem(
    &start_times,
    &pid,
    &timestamp,
    BPF_ANY
  );
  return 0;
}

SEC("tp/sched/sched_process_exit")
int process_finsih(struct trace_event_raw_sched_process_template *ctx){
  __u32 pid = ctx->pid;
  __u64 *start = bpf_map_lookup_elem(
    &start_times,
    &pid
  );

  if(!start)
    return 0;

  __u64 delta = bpf_ktime_get_ns() - *start;
  bpf_printk("PID: %d | Time in cpu: %llu ns", pid, delta);
  bpf_map_delete_elem(&start_times, &pid);
  return 0;
}
