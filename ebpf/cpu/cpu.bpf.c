#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Latence d'ordonnancement (run queue latency) :
 * temps entre le moment où une tâche devient prête (runnable) et le moment
 * où elle obtient réellement le CPU.
 *
 *   sched_wakeup / sched_wakeup_new -> t0 = now
 *   sched_switch (préemption)       -> t0 = now pour prev si elle reste runnable
 *   sched_switch (next)             -> latence = now - t0
 */

#define MAX_SLOTS 32
#define TASK_RUNNING 0

// PID (tid) -> timestamp du réveil
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u64);
} wakeup_times SEC(".maps");

// Histogramme log2 de la latence en microsecondes
// prq on ajoute le hist? c'est juste nue zone memoire dans le noyau
// c'est un tableau de 32 copie de cpu 
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_SLOTS);
    __type(key, __u32);
    __type(value, __u64);
} runq_latency_hist SEC(".maps");

// Somme des latences en ns : Prometheus en a besoin pour calculer la moyenne
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} runq_latency_sum_ns SEC(".maps");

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

static __always_inline void record_wakeup(__u32 pid)
{
    if (pid == 0) // tâche idle
        return;
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&wakeup_times, &pid, &ts, BPF_ANY);
}

// Le contexte réel est struct trace_event_raw_sched_wakeup_template (vmlinux.h)
SEC("tp/sched/sched_wakeup")
int handle_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
    record_wakeup(ctx->pid);
    return 0;
}

SEC("tp/sched/sched_wakeup_new")
int handle_wakeup_new(struct trace_event_raw_sched_wakeup_template *ctx)
{
    record_wakeup(ctx->pid);
    return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_switch, bool preempt, struct task_struct *prev,
             struct task_struct *next)
{
    /* Tâche préemptée mais toujours runnable : elle retourne dans la run
     * queue, sa latence commence maintenant. */
    if (prev->__state == TASK_RUNNING)
        record_wakeup(prev->pid);

    __u32 pid = next->pid;
    __u64 *wakeup = bpf_map_lookup_elem(&wakeup_times, &pid);
    if (!wakeup)
        return 0;

    __u64 latency_ns = bpf_ktime_get_ns() - *wakeup;
    bpf_map_delete_elem(&wakeup_times, &pid);

    __u32 slot = log2_u64(latency_ns / 1000);
    if (slot >= MAX_SLOTS)
        slot = MAX_SLOTS - 1;
    __u64 *count = bpf_map_lookup_elem(&runq_latency_hist, &slot);
    if (count)
        (*count)++;

    __u32 zero = 0;
    __u64 *sum = bpf_map_lookup_elem(&runq_latency_sum_ns, &zero);
    if (sum)
        *sum += latency_ns;

    return 0;
}
