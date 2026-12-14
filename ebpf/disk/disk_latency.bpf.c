#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10000);
  __type(key, __u32);
  __type(value, __u32);
} start_times SEC(".maps");

SEC("tp/block/block_rq_insert")
int BPF_PROG(disk_start, struct request *rq){
  __u64 key = (__u64)rq;
  __u64 timestamp = bpf_ktime_get_ns();

  bpf_map_update_elem(
    &start_times,
    &key,
    &timestamp,
    BPF_ANY
  );
  return 0;
}

SEC("tp/block/block_rq_complete")
int BPF_PROG(disk_end, struct request *rq, blk_status_t error){
  __u64 key = (__u64)rq;
  __u64 *start = bpf_map_lookup_elem(
    &start_times,
    &key
  );

  if(!start)
    return 0;

  __u64 delta = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&start_times, &key);
  return 0;
}
