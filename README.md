# Project 
d

## Modules :

- CPU Scheduler Monitoring (n3rfo ch7al dlw9t un process kytsna bch ykhd cpu, liee le temps)
N9do nktcho bih CPU scheduling latency.
ila w93 hadchi d une maniere reguliere, il nous donne : CPU contention

1. sched:sched_wakeup : process li wlat ready.
2. sched:sched_switch : temps li khdah proceess bch tkhd cpu.

Linux kernel : sched_wakeup(pid) , ebpf Programe : save timestamp
Linux kernel : sched_switch(next_pid), ebpf prgram: calculate latency : submit event to rust agent to export metrics.

Metrics li ghaywslona n9do nchofo bihom :

- Linux tracing:

kaykhlina n3rfo 3la cpu t spika, machighir percentage of usage of cpu, but the reason why.

- CPU tracing (perf)
- Memory tracing
- Network tracing
- System call tracing (strace - ltrace- ftrace)

bpfcc

**concepts a metriser pour le cpu monitoring** :

1. execve(), fork()user/kernel space 
2. 
3.
4.

- Memory Monitoring (tchof dght 3la la ram) liee pagination, swap
- Disk I/O monitoring, bch n3rfo wach disk howa sabab latency
- Network monitoring , nchof machakil d network
- Process Monitoring (nchof creation d process, termination parent - child)


## Code architecture
C : pour la creation de eBPF programs. (libbpf)
Rust : userspace agent, event processing, metrics aggregation, configuration (libbpf-rs), aya.
PromQL : monitoring queries.

ebpf/src/programs.c + Makefile
agent/src/.rs + Cargo.toml

diagnostics/

monitoring/

tests/.sh


chghadi nfhmo : whats happening when the kernel saves an event till y see the metrics in grafana.

1. Kernel generates an event.
2. eBPF program receives the event.
3. eBPF stores relevant information in a BPF map or ring buffer.
4. Rust agent reads the event.
5. Agent validates and processes it.
6. Metrics engine aggregates the information.
7. Prometheus scrapes the metrics.
8. Grafana visualizes the results

how to test it:

1. CPU Contention.
2. Memory pressure.
3. Disk I/O
4. Network retransmissions.

## eBPF repo 

1. 0-10 : basics
2. 

## requirements

```bash
sudo apt install clang llvm
sudo apt install libbpf-dev
```
