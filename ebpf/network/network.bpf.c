#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Retransmissions TCP.
 * Le contexte du tracepoint est struct trace_event_raw_tcp_retransmit_skb
 * (fourni par vmlinux.h) : pas besoin de recopier la structure à la main,
 * et CO-RE ajuste les offsets si le format change d'un noyau à l'autre.
 * sport et dport sont déjà en ordre hôte (le noyau fait ntohs dans le tracepoint).
 */

struct {
  /* compteur per-CPU : évite la contention sur un compteur global */
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} tcp_retransmission SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
  __uint(max_entries, 1024);
  __type(key, __u16);
  __type(value, __u64);
} tcp_retransmission_by_port SEC(".maps");

SEC("tp/tcp/tcp_retransmit_skb")
int tcp_retransmit(struct trace_event_raw_tcp_retransmit_skb *ctx)
{
  __u32 zero = 0;

  /* Compteur global */
  __u64 *total = bpf_map_lookup_elem(&tcp_retransmission, &zero);
  if (total)
    (*total)++;

  /* Compteur par port de service. Côté serveur, dport est le port éphémère du
   * client (ex : 51928) : on aurait une entrée par client. Le port du service
   * est presque toujours le plus petit des deux. */
  __u16 port = ctx->dport < ctx->sport ? ctx->dport : ctx->sport;
  __u64 *count = bpf_map_lookup_elem(&tcp_retransmission_by_port, &port);

  if (count) {
    (*count)++;
  } else {
    __u64 initial = 1;
    /* BPF_NOEXIST échoue si un autre CPU a créé l'entrée entre-temps :
     * on refait alors un lookup pour ne pas perdre l'événement. */
    if (bpf_map_update_elem(&tcp_retransmission_by_port, &port, &initial,
                            BPF_NOEXIST) != 0) {
      count = bpf_map_lookup_elem(&tcp_retransmission_by_port, &port);
      if (count)
        (*count)++;
    }
  }
  return 0;
}

/* L'agent Rust devra lire les valeurs de tous les CPU et les additionner. */
