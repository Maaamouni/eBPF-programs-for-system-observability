use prometheus::core::Collector;
use prometheus::{
    Counter,
    CounterVec,
    Encoder,
    Gauge,
    IntCounter,
    IntCounterVec,
    IntGaugeVec,
    Opts,
    Registry,
    TextEncoder,
};
// modules.
use super::histogram::BpfHistogram;
use crate::collectors::cpu::{CpuMetrics, ProcessMetrics};
use crate::collectors::disk::{DiskIoMetrics, DiskStats, OPS};
use crate::collectors::memory::{MemoryMetrics, OomMetrics, ReclaimStats, RECLAIM_KINDS};
use crate::collectors::network::{InterfaceStats, TcpMetrics};
use crate::collectors::pressure::Pressure;
use crate::ebpf::Histogram;

pub struct Metrics {
    pub registry: Registry,
    pub mem_available: Gauge,
    pub psi_some: Gauge,
    pub psi_full: Gauge,
    pub cpu_usage: Gauge,
    pub cpu_cores: Gauge,
    pub tcp_retransmissions: IntCounter,
    pub tcp_retransmissions_by_port: IntCounterVec,
    pub mem_total: Gauge,
    pub swap_total: Gauge,
    pub swap_free: Gauge,
    pub cpu_psi_some: Gauge,
    pub io_psi_some: Gauge,
    pub io_psi_full: Gauge,
    pub ebpf_loaded: IntGaugeVec,
    pub disk_bytes: IntCounterVec,
    pub disk_busy: CounterVec,
    pub net_bytes: IntCounterVec,
    pub net_errors: IntCounterVec,
    pub net_drops: IntCounterVec,
    pub disk_requests: IntCounterVec,
    pub disk_errors_by_status: IntCounterVec,
    pub reclaim_count: IntCounterVec,
    pub reclaim_seconds: CounterVec,
    pub reclaim_pages: IntCounterVec,
    pub disk_errors: IntCounter,
    pub oom_kills: IntCounter,
    pub process_execs: IntCounter,
    pub process_exits: IntCounter,
    pub process_cpu: Counter,
    pub runq_latency: BpfHistogram,
    pub process_lifetime: BpfHistogram,
    pub disk_latency: BpfHistogram,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        let mem_available = Gauge::new(
            "kestrel_memory_available_kilobytes",
            "Available memory in KB",
        ).unwrap();

        let psi_some = Gauge::new(
            "kestrel_memory_psi_some_avg10",
            "Memory PSI some avg10",
        ).unwrap();

        let psi_full = Gauge::new(
            "kestrel_memory_psi_full_avg10",
            "Memory PSI full avg10",
        ).unwrap();

        let cpu_usage = Gauge::new(
            "kestrel_cpu_usage_percent",
            "Global CPU usage in percent (from /proc/stat)",
        ).unwrap();

        let cpu_cores = Gauge::new(
            "kestrel_cpu_cores",
            "Number of logical CPU cores",
        ).unwrap();

        let tcp_retransmissions = IntCounter::new(
            "kestrel_tcp_retransmissions_total",
            "TCP retransmissions since the agent started (eBPF)",
        ).unwrap();

        let tcp_retransmissions_by_port = IntCounterVec::new(
            Opts::new(
                "kestrel_tcp_retransmissions_by_port_total",
                "TCP retransmissions by service port (eBPF)",
            ),
            &["port"],
        ).unwrap();

        let mem_total = Gauge::new("kestrel_memory_total_kilobytes", "Total memory in KB").unwrap();
        let swap_total = Gauge::new("kestrel_swap_total_kilobytes", "Total swap in KB").unwrap();
        let swap_free = Gauge::new("kestrel_swap_free_kilobytes", "Free swap in KB").unwrap();
        let cpu_psi_some = Gauge::new("kestrel_cpu_psi_some_avg10", "CPU PSI some avg10").unwrap();
        let io_psi_some = Gauge::new("kestrel_io_psi_some_avg10", "I/O PSI some avg10").unwrap();
        let io_psi_full = Gauge::new("kestrel_io_psi_full_avg10", "I/O PSI full avg10").unwrap();
        let ebpf_loaded = IntGaugeVec::new(
            Opts::new("kestrel_ebpf_program_loaded", "1 if the eBPF program is loaded, 0 otherwise"),
            &["program"],
        ).unwrap();
        let disk_bytes = IntCounterVec::new(
            Opts::new("kestrel_disk_bytes_total", "Bytes read and written (from /proc/diskstats)"),
            &["device", "op"],
        ).unwrap();
        let disk_busy = CounterVec::new(
            Opts::new("kestrel_disk_busy_seconds_total", "Time with at least one I/O in flight"),
            &["device"],
        ).unwrap();
        let net_bytes = IntCounterVec::new(
            Opts::new("kestrel_network_bytes_total", "Bytes received and sent (from /proc/net/dev)"),
            &["device", "direction"],
        ).unwrap();
        let net_errors = IntCounterVec::new(
            Opts::new("kestrel_network_errors_total", "Interface errors"),
            &["device", "direction"],
        ).unwrap();
        let net_drops = IntCounterVec::new(
            Opts::new("kestrel_network_drops_total", "Packets dropped by the interface"),
            &["device", "direction"],
        ).unwrap();
        let disk_requests = IntCounterVec::new(
            Opts::new("kestrel_disk_io_requests_total", "Completed disk requests (eBPF)"),
            &["op"],
        ).unwrap();
        let disk_errors_by_status = IntCounterVec::new(
            Opts::new("kestrel_disk_io_errors_by_status_total", "Failed disk requests by blk_status_t (eBPF)"),
            &["status"],
        ).unwrap();
        let reclaim_count = IntCounterVec::new(
            Opts::new("kestrel_memory_reclaim_total", "Memory reclaims (eBPF)"),
            &["kind"],
        ).unwrap();
        let reclaim_seconds = CounterVec::new(
            Opts::new("kestrel_memory_reclaim_seconds_total", "Time tasks spent reclaiming memory (eBPF)"),
            &["kind"],
        ).unwrap();
        let reclaim_pages = IntCounterVec::new(
            Opts::new("kestrel_memory_reclaimed_pages_total", "Pages reclaimed (eBPF)"),
            &["kind"],
        ).unwrap();
        let disk_errors = IntCounter::new("kestrel_disk_io_errors_total", "Failed disk requests (eBPF)").unwrap();
        let oom_kills = IntCounter::new("kestrel_oom_kills_total", "Processes killed by the OOM killer (eBPF)").unwrap();
        let process_execs = IntCounter::new("kestrel_process_execs_total", "Programs executed (eBPF)").unwrap();
        let process_exits = IntCounter::new("kestrel_process_exits_total", "Processes terminated (eBPF)").unwrap();
        let process_cpu = Counter::new("kestrel_process_cpu_seconds_total", "CPU time used by terminated threads (eBPF)").unwrap();
        let runq_latency = BpfHistogram::new(
            "kestrel_runq_latency_seconds",
            "Time a runnable task waits for a CPU (eBPF)",
            None,
            1e-6,
        );
        let process_lifetime = BpfHistogram::new(
            "kestrel_process_lifetime_seconds",
            "Time between exec and exit (eBPF)",
            None,
            1e-3,
        );
        let disk_latency = BpfHistogram::new(
            "kestrel_disk_io_latency_seconds",
            "Disk request latency (eBPF)",
            Some("op"),
            1e-6,
        );

        registry.register(Box::new(mem_available.clone())).unwrap();
        registry.register(Box::new(cpu_usage.clone())).unwrap();
        registry.register(Box::new(cpu_cores.clone())).unwrap();
        registry.register(Box::new(psi_some.clone())).unwrap();
        registry.register(Box::new(psi_full.clone())).unwrap();
        registry.register(Box::new(mem_total.clone())).unwrap();
        registry.register(Box::new(swap_total.clone())).unwrap();
        registry.register(Box::new(swap_free.clone())).unwrap();
        registry.register(Box::new(cpu_psi_some.clone())).unwrap();
        registry.register(Box::new(io_psi_some.clone())).unwrap();
        registry.register(Box::new(io_psi_full.clone())).unwrap();
        registry.register(Box::new(ebpf_loaded.clone())).unwrap();
        registry.register(Box::new(disk_bytes.clone())).unwrap();
        registry.register(Box::new(disk_busy.clone())).unwrap();
        registry.register(Box::new(net_bytes.clone())).unwrap();
        registry.register(Box::new(net_errors.clone())).unwrap();
        registry.register(Box::new(net_drops.clone())).unwrap();

        Self {
            registry,
            mem_available,
            psi_some,
            psi_full,
            cpu_usage,
            cpu_cores,
            tcp_retransmissions,
            tcp_retransmissions_by_port,
            mem_total,
            swap_total,
            swap_free,
            cpu_psi_some,
            io_psi_some,
            io_psi_full,
            ebpf_loaded,
            disk_bytes,
            disk_busy,
            net_bytes,
            net_errors,
            net_drops,
            disk_requests,
            disk_errors_by_status,
            reclaim_count,
            reclaim_seconds,
            reclaim_pages,
            disk_errors,
            oom_kills,
            process_execs,
            process_exits,
            process_cpu,
            runq_latency,
            process_lifetime,
            disk_latency,
        }
    }

    // Les register_* sont appelés seulement si le programme eBPF est chargé :
    // sinon /metrics afficherait un 0 trompeur au lieu d'une métrique absente.

    fn register<C: Collector + Clone + 'static>(&self, metric: &C) {
        self.registry.register(Box::new(metric.clone())).unwrap();
    }

    pub fn register_tcp(&self) {
        self.register(&self.tcp_retransmissions);
        self.register(&self.tcp_retransmissions_by_port);
    }

    pub fn register_runq(&self) {
        self.register(&self.runq_latency);
    }

    pub fn register_process(&self) {
        self.register(&self.process_execs);
        self.register(&self.process_exits);
        self.register(&self.process_cpu);
        self.register(&self.process_lifetime);
    }

    pub fn register_disk_io(&self) {
        self.register(&self.disk_requests);
        self.register(&self.disk_latency);
        self.register(&self.disk_errors);
        self.register(&self.disk_errors_by_status);
    }

    pub fn register_reclaim(&self) {
        self.register(&self.reclaim_count);
        self.register(&self.reclaim_seconds);
        self.register(&self.reclaim_pages);
    }

    pub fn register_oom(&self) {
        self.register(&self.oom_kills);
    }

    pub fn set_ebpf_loaded(&self, program: &str, loaded: bool) {
        self.ebpf_loaded.with_label_values(&[program]).set(loaded.into());
    }

    pub fn update_memory(&self, memory: &MemoryMetrics) {
        self.mem_available.set(memory.mem_available_kb as f64);
        self.mem_total.set(memory.mem_total_kb as f64);
        self.swap_total.set(memory.swap_total_kb as f64);
        self.swap_free.set(memory.swap_free_kb as f64);
    }

    pub fn update_pressure(&self, resource: &str, pressure: &Pressure) {
        match resource {
            // cpu "full" n'a pas de sens au niveau du système (toujours 0)
            "cpu" => self.cpu_psi_some.set(pressure.some_avg10),
            "io" => {
                self.io_psi_some.set(pressure.some_avg10);
                self.io_psi_full.set(pressure.full_avg10);
            }
            _ => {
                self.psi_some.set(pressure.some_avg10);
                self.psi_full.set(pressure.full_avg10);
            }
        }
    }

    pub fn update_diskstats(&self, disks: &[DiskStats]) {
        for disk in disks {
            let device = disk.device.as_str();
            advance_to(&self.disk_bytes.with_label_values(&[device, "read"]), disk.read_bytes);
            advance_to(&self.disk_bytes.with_label_values(&[device, "write"]), disk.written_bytes);
            advance_seconds_to(&self.disk_busy.with_label_values(&[device]), disk.busy_ms as f64 / 1e3);
        }
    }

    pub fn update_interfaces(&self, interfaces: &[InterfaceStats]) {
        for interface in interfaces {
            for (direction, stats) in [("rx", &interface.rx), ("tx", &interface.tx)] {
                let labels = [interface.device.as_str(), direction];
                advance_to(&self.net_bytes.with_label_values(&labels), stats.bytes);
                advance_to(&self.net_errors.with_label_values(&labels), stats.errors);
                advance_to(&self.net_drops.with_label_values(&labels), stats.drops);
            }
        }
    }

    pub fn update_runq(&self, latency: Histogram) {
        self.runq_latency.set("", latency);
    }

    pub fn update_process(&self, process: ProcessMetrics) {
        advance_to(&self.process_execs, process.execs);
        advance_to(&self.process_exits, process.exits);
        advance_seconds_to(&self.process_cpu, process.cpu_ns as f64 / 1e9);
        self.process_lifetime.set("", process.lifetime);
    }

    pub fn update_disk_io(&self, io: DiskIoMetrics) {
        for ((op, requests), latency) in OPS.into_iter().zip(io.requests).zip(io.latency) {
            advance_to(&self.disk_requests.with_label_values(&[op]), requests);
            self.disk_latency.set(op, latency);
        }
        advance_to(&self.disk_errors, io.errors);
        for (status, total) in &io.errors_by_status {
            let counter = self.disk_errors_by_status.with_label_values(&[status.to_string().as_str()]);
            advance_to(&counter, *total);
        }
    }

    pub fn update_reclaim(&self, reclaim: &[ReclaimStats]) {
        for (kind, stats) in RECLAIM_KINDS.into_iter().zip(reclaim) {
            advance_to(&self.reclaim_count.with_label_values(&[kind]), stats.count);
            advance_to(&self.reclaim_pages.with_label_values(&[kind]), stats.pages);
            advance_seconds_to(
                &self.reclaim_seconds.with_label_values(&[kind]),
                stats.duration_ns as f64 / 1e9,
            );
        }
    }

    pub fn update_oom(&self, oom: &OomMetrics) {
        advance_to(&self.oom_kills, oom.kills);
        // Le nom du processus va dans les logs, pas dans un label : un label
        // par processus créerait trop de séries dans Prometheus.
        for victim in &oom.victims {
            println!(
                "OOM kill: {} (pid {}, uid {}, anon-rss {} kB)",
                victim.comm, victim.pid, victim.uid, victim.anon_rss_kb
            );
        }
    }

    pub fn update_cpu(&self, cpu: &CpuMetrics) {
        self.cpu_usage.set(cpu.usage_percent);
        self.cpu_cores.set(cpu.cores as f64);
    }

    pub fn update_tcp(&self, tcp: &TcpMetrics) {
        advance_to(&self.tcp_retransmissions, tcp.retransmissions);
        for (port, total) in &tcp.by_port {
            let counter = self
                .tcp_retransmissions_by_port
                .with_label_values(&[port.to_string().as_str()]);
            advance_to(&counter, *total);
        }
    }

    pub fn encode(&self) -> Result<String, Box<dyn std::error::Error>> {
        let encoder = TextEncoder::new();
        let families = self.registry.gather();

        let mut buffer = Vec::new();
        encoder.encode(&families, &mut buffer)?;

        Ok(String::from_utf8(buffer)?)
    }
}

/// La source (map eBPF, /proc) contient déjà un total cumulé, et un Counter ne
/// sait qu'augmenter : on ajoute donc seulement la différence.
/// Si le total a baissé (interface recréée...), on repart de zéro ; Prometheus
/// sait gérer ces remises à zéro.
fn advance_to(counter: &IntCounter, total: u64) {
    if total < counter.get() {
        counter.reset();
    }
    counter.inc_by(total - counter.get());
}

/// Même chose pour les durées en secondes. La tolérance évite de prendre une
/// erreur d'arrondi des flottants pour une remise à zéro.
fn advance_seconds_to(counter: &Counter, total: f64) {
    if total < counter.get() - 1e-6 {
        counter.reset();
    }
    counter.inc_by((total - counter.get()).max(0.0));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_totals_are_not_added_twice() {
        let metrics = Metrics::new();
        metrics.register_tcp();
        for total in [5, 5, 8] {
            metrics.update_tcp(&TcpMetrics {
                retransmissions: total,
                by_port: vec![(443, total)],
            });
        }
        let text = metrics.encode().unwrap();
        assert!(text.contains("kestrel_tcp_retransmissions_total 8\n"));
        assert!(text.contains("kestrel_tcp_retransmissions_by_port_total{port=\"443\"} 8\n"));
    }

    #[test]
    fn counters_restart_when_the_source_does() {
        let counter = IntCounter::new("c", "c").unwrap();
        for total in [100, 150, 20] {
            advance_to(&counter, total);
        }
        assert_eq!(counter.get(), 20);
    }

    #[test]
    fn tcp_metrics_are_absent_without_ebpf() {
        assert!(!Metrics::new().encode().unwrap().contains("kestrel_tcp"));
    }
}
