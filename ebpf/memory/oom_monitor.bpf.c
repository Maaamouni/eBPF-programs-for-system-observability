#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual GPL/BSD";

SEC("tp/oom/mark_victim")
int process_killed(struct trace_event_raw_oom_mark_victim *ctx){
  
  return 0;
}
