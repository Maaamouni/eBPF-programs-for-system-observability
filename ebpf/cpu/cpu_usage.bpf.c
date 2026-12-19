// Durée de vie et temps CPU réel par processus : exec -> exit
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Attention : now(exit) - now(exec) est un temps "mur" (wall clock), pas un
 * temps CPU : un processus qui dort 10 s aurait 10 s. Le vrai temps passé sur
 * le CPU est task->se.sum_exec_runtime, lu au moment de l'exit.
 */

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32768);
  __type(key, __u32);
  __type(value, __u64);
} start_times SEC(".maps");

SEC("tp/sched/sched_process_exec")
int process_debut(struct trace_event_raw_sched_process_exec *ctx)
{
  __u32 pid = ctx->pid;
  __u64 timestamp = bpf_ktime_get_ns();

  bpf_map_update_elem(&start_times, &pid, &timestamp, BPF_ANY);
  return 0;
}

SEC("tp/sched/sched_process_exit")
int process_fin(struct trace_event_raw_sched_process_template *ctx)
{
  __u32 pid = ctx->pid;
  __u64 *start = bpf_map_lookup_elem(&start_times, &pid);

  if (!start)
    return 0;

  __u64 wall_ns = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&start_times, &pid);

  /* À sched_process_exit, la tâche courante est celle qui se termine. */
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  __u64 cpu_ns = BPF_CORE_READ(task, se.sum_exec_runtime);

  bpf_printk("PID: %d | wall: %llu ns | cpu: %llu ns", pid, wall_ns, cpu_ns);
  return 0;
}
