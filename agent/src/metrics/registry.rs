use prometheus::{
    Encoder,
    Gauge,
    Registry,
    TextEncoder,
};
// modules.
use crate::collectors::cpu::CpuMetrics;
use crate::collectors::memory::MemoryMetrics;

pub struct Metrics {
    pub registry: Registry,
    pub mem_available: Gauge,
    pub psi_some: Gauge,
    pub psi_full: Gauge,
    pub cpu_usage: Gauge,
    pub cpu_cores: Gauge,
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

        registry.register(Box::new(mem_available.clone())).unwrap();
        registry.register(Box::new(cpu_usage.clone())).unwrap();
        registry.register(Box::new(cpu_cores.clone())).unwrap();
        registry.register(Box::new(psi_some.clone())).unwrap();
        registry.register(Box::new(psi_full.clone())).unwrap();

        Self {
            registry,
            mem_available,
            psi_some,
            psi_full,
            cpu_usage,
            cpu_cores,
        }
    }

    pub fn update_memory(&self, memory: &MemoryMetrics) {
        self.mem_available.set(memory.mem_available_kb as f64);
        self.psi_some.set(memory.psi_some_avg10);
        self.psi_full.set(memory.psi_full_avg10);
    }

    pub fn update_cpu(&self, cpu: &CpuMetrics) {
        self.cpu_usage.set(cpu.usage_percent);
        self.cpu_cores.set(cpu.cores as f64);
    }

    pub fn encode(&self) -> Result<String, Box<dyn std::error::Error>> {
        let encoder = TextEncoder::new();
        let families = self.registry.gather();

        let mut buffer = Vec::new();
        encoder.encode(&families, &mut buffer)?;

        Ok(String::from_utf8(buffer)?)
    }
}
