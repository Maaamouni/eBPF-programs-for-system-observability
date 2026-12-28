// Vie des processus : exec -> exit, durée de vie et temps CPU réel
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Attention : now(exit) - now(exec) est un temps "mur" (wall clock), pas un
 * temps CPU : un processus qui dort 10 s aurait 10 s. Le vrai temps passé sur
 * le CPU est task->se.sum_exec_runtime, lu au moment de l'exit.
 */

#define MAX_SLOTS 32 /* buckets log2 en millisecondes */

/* Index dans process_counters */
#define COUNT_EXEC 0
#define COUNT_EXIT 1
#define CPU_NS     2

/* pid du processus (tgid) -> timestamp de l'exec */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32768);
  __type(key, __u32);
  __type(value, __u64);
} start_times SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 3);
  __type(key, __u32);
  __type(value, __u64);
} process_counters SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, MAX_SLOTS);
  __type(key, __u32);
  __type(value, __u64);
} process_lifetime_hist SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} process_lifetime_sum_ns SEC(".maps");

static __always_inline void incr(void *map, __u32 key, __u64 val)
{
  __u64 *v = bpf_map_lookup_elem(map, &key);
  if (v)
    *v += val;
}

/* Même fonction que dans cpu.bpf.c et disk_latency.bpf.c */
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

SEC("tp/sched/sched_process_exec")
int process_debut(struct trace_event_raw_sched_process_exec *ctx)
{
  __u32 pid = ctx->pid;
  __u64 timestamp = bpf_ktime_get_ns();

  bpf_map_update_elem(&start_times, &pid, &timestamp, BPF_ANY);
  incr(&process_counters, COUNT_EXEC, 1);
  return 0;
}

/* Ce tracepoint se déclenche pour chaque THREAD, pas chaque processus. */
SEC("tp/sched/sched_process_exit")
int process_fin(void *ctx)
{
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 tid = (__u32)pid_tgid;
  __u32 pid = pid_tgid >> 32;

  /* La tâche courante est celle qui se termine. On ajoute le temps CPU de
   * chaque thread : la somme est donc juste pour les programmes multi-threads. */
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  incr(&process_counters, CPU_NS, BPF_CORE_READ(task, se.sum_exec_runtime));

  /* Thread principal seulement : une fois par processus. */
  if (tid != pid)
    return 0;
  incr(&process_counters, COUNT_EXIT, 1);

  __u64 *start = bpf_map_lookup_elem(&start_times, &pid);
  if (!start)
    return 0; /* lancé avant l'agent, ou fork sans exec */

  __u64 wall_ns = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&start_times, &pid);

  __u32 slot = log2_u64(wall_ns / 1000000);
  if (slot >= MAX_SLOTS)
    slot = MAX_SLOTS - 1;
  incr(&process_lifetime_hist, slot, 1);
  incr(&process_lifetime_sum_ns, 0, wall_ns);
  return 0;
}
