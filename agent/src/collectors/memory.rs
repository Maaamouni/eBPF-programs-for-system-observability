use std::error::Error;
use std::fs;
use std::sync::mpsc::{channel, Receiver};

use libbpf_rs::{RingBuffer, RingBufferBuilder};

use crate::ebpf::{read_percpu, EbpfModule};

pub struct MemoryMetrics {
    pub mem_available_kb: u64,
    pub mem_total_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

pub fn collect_memory() -> Result<MemoryMetrics, Box<dyn std::error::Error>> {
    // Read /proc/meminfo
    let meminfo = fs::read_to_string("/proc/meminfo")?;

    Ok(MemoryMetrics {
        mem_available_kb: parse_meminfo(&meminfo, "MemAvailable")?,
        mem_total_kb: parse_meminfo(&meminfo, "MemTotal")?,
        swap_total_kb: parse_meminfo(&meminfo, "SwapTotal")?,
        swap_free_kb: parse_meminfo(&meminfo, "SwapFree")?,
    })
}

fn parse_meminfo(meminfo: &str, name: &str) -> Result<u64, Box<dyn Error>> {
    let value = meminfo
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| *key == name)
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .ok_or_else(|| format!("{name} not found in /proc/meminfo"))?
        .parse()?;
    Ok(value)
}

// --- eBPF : récupération mémoire (reclaim) ---

/// Ordre de RECLAIM_DIRECT, RECLAIM_MEMCG dans memory.bpf.c
pub const RECLAIM_KINDS: [&str; 2] = ["direct", "memcg"];

/// struct reclaim_info de memory.bpf.c
pub struct ReclaimStats {
    pub count: u64,
    pub duration_ns: u64,
    pub pages: u64,
}

pub struct ReclaimCollector {
    module: EbpfModule,
}

impl ReclaimCollector {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self { module: EbpfModule::load("memory/memory.bpf.o")? })
    }

    /// Même ordre que RECLAIM_KINDS.
    pub fn collect(&self) -> Result<Vec<ReclaimStats>, Box<dyn Error>> {
        let map = self.module.map("reclaim_stats")?;
        (0..RECLAIM_KINDS.len() as u32)
            .map(|kind| {
                let [count, duration_ns, pages] = read_percpu(&map, &kind.to_ne_bytes())?;
                Ok(ReclaimStats { count, duration_ns, pages })
            })
            .collect()
    }
}

// --- eBPF : OOM killer ---

/// Processus tué par l'OOM killer (struct victim_info de oom_monitor.bpf.c).
#[derive(Debug, PartialEq)]
pub struct OomVictim {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub anon_rss_kb: u64,
}

pub struct OomMetrics {
    pub kills: u64,
    /// Victimes depuis la lecture précédente.
    pub victims: Vec<OomVictim>,
}

pub struct OomCollector {
    // Avant `module` : Rust libère les champs dans l'ordre de déclaration
    ring: RingBuffer<'static>,
    victims: Receiver<OomVictim>,
    module: EbpfModule,
}

impl OomCollector {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        let module = EbpfModule::load("memory/oom_monitor.bpf.o")?;
        let (sender, victims) = channel();
        let ring = {
            let events = module.map("oom_events")?;
            let mut builder = RingBufferBuilder::new();
            builder.add(&events, move |data| {
                match parse_victim(data) {
                    Some(victim) => _ = sender.send(victim),
                    None => eprintln!("Unexpected OOM event size: {} bytes", data.len()),
                }
                0
            })?;
            builder.build()?
        };
        Ok(Self { ring, victims, module })
    }

    pub fn collect(&self) -> Result<OomMetrics, Box<dyn Error>> {
        self.ring.consume()?;
        let [kills] = read_percpu(&self.module.map("oom_kills_total")?, &0u32.to_ne_bytes())?;
        Ok(OomMetrics { kills, victims: self.victims.try_iter().collect() })
    }
}

/// Offsets de struct victim_info :
/// 0 timestamp, 8 total_vm, 16 anon_rss, 24 file_rss, 32 shmem_rss,
/// 40 pgtables, 48 pid, 52 uid, 56 oom_score_adj (s16), 58 comm[16]
fn parse_victim(data: &[u8]) -> Option<OomVictim> {
    let u32_at = |at: usize| Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let comm = data.get(58..74)?;
    let end = comm.iter().position(|b| *b == 0).unwrap_or(comm.len());
    Some(OomVictim {
        pid: u32_at(48)?,
        uid: u32_at(52)?,
        comm: String::from_utf8_lossy(&comm[..end]).into_owned(),
        anon_rss_kb: u64::from_ne_bytes(data.get(16..24)?.try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_matches_the_exact_name() {
        let text = "SwapTotalX: 1 kB\nMemTotal:  16000 kB\nSwapTotal:   0 kB\n";
        assert_eq!(parse_meminfo(text, "MemTotal").unwrap(), 16000);
        assert_eq!(parse_meminfo(text, "SwapTotal").unwrap(), 0);
        assert!(parse_meminfo(text, "SwapFree").is_err());
    }

    #[test]
    fn parses_oom_victim() {
        let mut data = vec![0u8; 80];
        data[16..24].copy_from_slice(&4096u64.to_ne_bytes());
        data[48..52].copy_from_slice(&1234u32.to_ne_bytes());
        data[52..56].copy_from_slice(&1000u32.to_ne_bytes());
        data[58..62].copy_from_slice(b"tail");
        let expected = OomVictim { pid: 1234, uid: 1000, comm: "tail".into(), anon_rss_kb: 4096 };
        assert_eq!(parse_victim(&data), Some(expected));
        assert_eq!(parse_victim(&data[..60]), None);
    }
}

