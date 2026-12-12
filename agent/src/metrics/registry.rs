use prometheus::{
    Encoder,
    Gauge,
    Registry,
    TextEncoder,
};
// modules.
use crate::collectors::memory::MemoryMetrics;

pub struct Metrics {
    pub registry: Registry,
    pub mem_available: Gauge,
    pub psi_some: Gauge,
    pub psi_full: Gauge,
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

        registry.register(Box::new(mem_available.clone())).unwrap();
        registry.register(Box::new(psi_some.clone())).unwrap();
        registry.register(Box::new(psi_full.clone())).unwrap();

        Self {
            registry,
            mem_available,
            psi_some,
            psi_full,
        }
    }

    pub fn update_memory(&self, memory: &MemoryMetrics) {
        self.mem_available.set(memory.mem_available_kb as f64);
        self.psi_some.set(memory.psi_some_avg10);
        self.psi_full.set(memory.psi_full_avg10);
    }

    pub fn encode(&self) -> Result<String, Box<dyn std::error::Error>> {
        let encoder = TextEncoder::new();
        let families = self.registry.gather();

        let mut buffer = Vec::new();
        encoder.encode(&families, &mut buffer)?;

        Ok(String::from_utf8(buffer)?)
    }
}
