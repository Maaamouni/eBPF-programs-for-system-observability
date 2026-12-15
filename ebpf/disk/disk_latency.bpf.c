#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
char LICENSE[] SEC("license") = "Dual BSD/GPL";

// #define BLK_STS_OK 0

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} nbr_total SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10000);
  __type(key, __u32);
  __type(value, __u64);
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
  // on calcule le nombre total de demnde de lecture sur disque qui sont fait.
  if ((rq->cmd_flags & 0xff) != REQ_OP_WRITE)
    return 0;

  __u32 cpt = 0;
  blk_status_t status = ;

  __u64 *total = bpf_map_lookup_elem(
    &nbr_total, &cpt
  );
  __u64 key = (__u64)rq;
  __u64 *start = bpf_map_lookup_elem(
    &start_times,
    &key
  );

  if(total)
    (*total)++;
  
    if(!start)
    return 0;

  __u64 delta = bpf_ktime_get_ns() - *start;
  bpf_map_delete_elem(&start_times, &key);
  return 0;
}

/*SEC("tp/block/tracepoint:block:block_rq_error")
int compter_nbr_err(){
}*/

SEC("tp_btf/block_rq_error")
int BPF_PROG(disk_error, struct request *rq, blk_status_t error, unsigned int nr_bytes){
  __u32 idx = 0;
  __u64 *total = bpf_map_lookup_elem(&disk_io_errors_total, &idx);
  if (total)
    (*total)++;
  return 0;
}
