use std::error::Error;
use std::fs;

use crate::ebpf::{read_histogram, read_percpu, EbpfModule, Histogram};

/// Échantillon brut de la ligne agrégée `cpu` de /proc/stat (en jiffies).
#[derive(Clone, Copy, Default)]
pub struct CpuSample {
    pub idle: u64,  // idle + iowait
    pub total: u64, // somme de tous les champs
}

pub struct CpuMetrics {
    /// Utilisation CPU globale en % entre deux échantillons.
    pub usage_percent: f64,
    /// Nombre de cœurs logiques.
    pub cores: u64,
    /// Échantillon courant, à repasser à l'appel suivant.
    pub sample: CpuSample,
}

// Result<T, E> pour gérer les erreurs : enum Result<T, E> { Ok(T), Err(E) }
//
// L'utilisation CPU est un delta : il faut l'échantillon précédent.
// Au premier appel (`previous == None`), usage_percent vaut 0.
pub fn collect_cpu(previous: Option<CpuSample>) -> Result<CpuMetrics, Box<dyn std::error::Error>> {
    let stat = fs::read_to_string("/proc/stat")?;
    parse_cpu(&stat, previous)
}

fn parse_cpu(stat: &str, previous: Option<CpuSample>) -> Result<CpuMetrics, Box<dyn std::error::Error>> {
    let line = stat
        .lines()
        .find(|l| l.starts_with("cpu "))
        .ok_or("cpu line not found in /proc/stat")?;

    // user nice system idle iowait irq softirq steal guest guest_nice
    let fields = line
        .split_whitespace()
        .skip(1)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()?;
    if fields.len() < 4 {
        return Err("unexpected /proc/stat format".into());
    }

    // guest et guest_nice sont déjà inclus dans user et nice : on les exclut
    let total: u64 = fields.iter().take(8).sum();
    let idle = fields[3] + fields.get(4).copied().unwrap_or(0);
    let sample = CpuSample { idle, total };

    let cores = stat
        .lines()
        .filter(|l| l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit))
        .count() as u64;

    let usage_percent = match previous {
        Some(prev) if total > prev.total => {
            let d_total = (total - prev.total) as f64;
            let d_idle = idle.saturating_sub(prev.idle) as f64;
            (1.0 - d_idle / d_total) * 100.0
        }
        _ => 0.0,
    };

    Ok(CpuMetrics { usage_percent, cores, sample })
}

// --- eBPF : attente dans la file d'exécution (run queue) ---

pub struct RunqCollector {
    module: EbpfModule,
}

impl RunqCollector {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self { module: EbpfModule::load("cpu/cpu.bpf.o")? })
    }

    pub fn collect(&self) -> Result<Histogram, Box<dyn Error>> {
        read_histogram(
            &self.module.map("runq_latency_hist")?,
            &self.module.map("runq_latency_sum_ns")?,
            0,
        )
    }
}

// --- eBPF : vie des processus ---

pub struct ProcessMetrics {
    pub execs: u64,
    pub exits: u64,
    /// Temps CPU consommé par les threads déjà terminés.
    pub cpu_ns: u64,
    pub lifetime: Histogram,
}

pub struct ProcessCollector {
    module: EbpfModule,
}

impl ProcessCollector {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self { module: EbpfModule::load("cpu/cpu_usage.bpf.o")? })
    }

    pub fn collect(&self) -> Result<ProcessMetrics, Box<dyn Error>> {
        // Ordre de COUNT_EXEC, COUNT_EXIT, CPU_NS dans cpu_usage.bpf.c
        let counters = self.module.map("process_counters")?;
        let [execs] = read_percpu(&counters, &0u32.to_ne_bytes())?;
        let [exits] = read_percpu(&counters, &1u32.to_ne_bytes())?;
        let [cpu_ns] = read_percpu(&counters, &2u32.to_ne_bytes())?;
        let lifetime = read_histogram(
            &self.module.map("process_lifetime_hist")?,
            &self.module.map("process_lifetime_sum_ns")?,
            0,
        )?;
        Ok(ProcessMetrics { execs, exits, cpu_ns, lifetime })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_usage_between_samples() {
        let a = "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 0 0 0\ncpu1 1 0 0 0\n";
        let b = "cpu  150 0 150 900 0 0 0 0 0 0\ncpu0 1 0 0 0\ncpu1 1 0 0 0\n";
        let first = parse_cpu(a, None).unwrap();
        assert_eq!(first.cores, 2);
        assert_eq!(first.usage_percent, 0.0);
        let second = parse_cpu(b, Some(first.sample)).unwrap();
        // delta total = 200, delta idle = 100 -> 50 %
        assert!((second.usage_percent - 50.0).abs() < 1e-9);
    }
}
