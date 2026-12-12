#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Memory monitoring
 * 1. Memeory pressure: RAM uses only 60% but its application are too slow.
 * Memory recalaim.
 * 
 * sudo bpftrace -lv "tracepoint:vmscan:mm_vmscan_memcg_reclaim_begin"
    tracepoint:vmscan:mm_vmscan_memcg_reclaim_begin
    unsigned long gfp_flags
    u64 memcg_id
    int order 

    sudo bpftrace -lv "tracepoint:vmscan:mm_vmscan_memcg_reclaim_end"
tracepoint:vmscan:mm_vmscan_memcg_reclaim_end
    unsigned long nr_reclaimed
    u64 memcg_id
 * */

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// decalaration pour le map.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10240);
  __type(key, __u32);
  __type(value, struct reclaim_info);
} wakeup_times SEC(".maps");

struct reclaim_info {
  __u64 direct_reclaim_total;
  __u64 direct_reclaim_duration;
  __u64 direct_reclaim_pages_reclaimed_total;
  __u64 direct_reclaim_active;
};

struct mm_vmscan_memcg_reclaim_begin {
  unsigned long gfp_flags;
  __u64 memcg_id;
  __s32 order;
};

struct mm_vmscan_memcg_reclaim_end {
  unsigned long nr_reclaimed;
  __u64 memcg_id;
};

SEC("tp/vmscan/mm_vmscan_memcg_reclaim_begin")
int reclaim_begin(struct mm_vmscan_memcg_reclaim_begin *ctx){
  __u32 pid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
  __u64 timestamp = bpf_ktime_get_ns(); // returns the current kernel time in nanosecond
  // 
  bpf_map_update_elem(
    &wakeup_times,
    &pid,
    &timestamp,
    BPF_ANY
  );

  return 0;
}

SEC("tp/vmscan/mm_vmscan_memcg_reclaim_end")
int reclaim_end(struct mm_vmscan_memcg_reclaim_end *ctx){
  __u32 pid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
  __u64 *wakeup = bpf_map_lookup_elem(
    &wakeup_times,
    &pid
  );

  if (!wakeup)
    return 0;
  
  __u64 latency = bpf_ktime_get_ns() - *wakeup;
  bpf_printk("PID: %d | Latency: %%llu ns", pid, latency);
  bpf_map_delete_elem(&wakeup_times, &pid);
  return 0;
}
