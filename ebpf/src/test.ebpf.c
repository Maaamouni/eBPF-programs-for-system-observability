// The bpf program that will be executed in the kernel

// cpu monitoring
// the idea behind, we want to see why our cpu spikes, cpu spikes -> top process cpu usage 
// we detect process creation
#include <vmlinux.h> // file has linux kernel types and structures.
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";
// task 1: cpu scheduling latency, holding a process before got into cpu. 

// PID -> wakeup timestamp
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u64);
} wakeup_times SEC(".maps");

struct sched_wakeup_ctx {
    __u64 common_header;
    char comm[16];
    __s32 pid;
    __s32 prio;
    __s32 success;
    __s32 target_cpu;
};

// Tracepoint: sched_wakeup
SEC("tp/sched/sched_wakeup")
int handle_wakeup(struct sched_wakeup_ctx *ctx)
{
    __u32 pid = ctx->pid;
    __u64 timestamp = bpf_ktime_get_ns();

    bpf_map_update_elem(
        &wakeup_times,
        &pid,
        &timestamp,
        BPF_ANY
    );

    return 0;
}

// Tracepoint: sched_switch
SEC("tp/sched/sched_switch")
int handle_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u32 pid = ctx->next_pid;

    __u64 *wakeup = bpf_map_lookup_elem(
        &wakeup_times,
        &pid
    );

    if (!wakeup)
        return 0;

    __u64 latency = bpf_ktime_get_ns() - *wakeup;

    // TODO:
    // Send latency to Ring Buffer
    // Or update a histogram map
    
    bpf_printk("PID: %d | Latency: %llu ns", pid, latency);
    bpf_map_delete_elem(&wakeup_times, &pid);

    return 0;
}

