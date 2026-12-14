#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct tcp_retransmit_ctx {
  struct trace_entry ent;

  const void * skbaddr;
  const void * skaddr;
  
  int state;
  
  __u16 sport;
  __u16 dport;
  __u16 family;
  
  __u8 saddr[4];
  __u8 daddr[4];
  
  __u8 saddr_v6[16];
  __u8 daddr_v6[16];
  int err;
};

struct {
  //per cpu counter pour que cela evite de modifier le compteur global.
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} tcp_retransmission SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, __u64);
} tcp_retransmission_by_port SEC(".maps");

SEC("tp/tcp/tcp_retransmit_skb")
int tcp_retransmit(struct tcp_retransmit_ctx *ctx)
{
    __u32 zero = 0;

    /* Increment global counter */
    __u64 *total = bpf_map_lookup_elem(
        &tcp_retransmissions, &zero
    );

    if (total)
        (*total)++;

    /* Increment counter by destination port */
    __u16 port = ctx->dport;

    __u64 *count = bpf_map_lookup_elem(
        &tcp_retransmissions_by_port, &port
    );

    if (count) {
        (*count)++;
    } else {
        __u64 initial = 1;

        bpf_map_update_elem(
            &tcp_retransmissions_by_port,
            &port,
            &initial,
            BPF_NOEXIST
        );
    }
  return 0;
}

//<Up>Ton Rust agent devra lire les valeurs de tous les CPUs et les additionner.
