use std::error::Error;
use std::fs;

use libbpf_rs::MapCore;

use crate::ebpf::{read_histogram, read_percpu, EbpfModule, Histogram};

/// Ordre de OP_READ, OP_WRITE, OP_OTHER dans disk_latency.bpf.c
pub const OPS: [&str; 3] = ["read", "write", "other"];

// --- /proc/diskstats : débit ---

#[derive(Debug, PartialEq)]
pub struct DiskStats {
    pub device: String,
    pub read_bytes: u64,
    pub written_bytes: u64,
    /// Temps pendant lequel au moins une requête était en cours.
    pub busy_ms: u64,
}

pub fn collect_diskstats() -> Result<Vec<DiskStats>, Box<dyn Error>> {
    // /sys/block ne contient que les disques entiers, pas les partitions
    let mut disks = Vec::new();
    for entry in fs::read_dir("/sys/block")? {
        // '/' dans un nom de disque devient '!' dans /sys
        let name = entry?.file_name().to_string_lossy().replace('!', "/");
        if !["loop", "ram"].iter().any(|prefix| name.starts_with(prefix)) {
            disks.push(name);
        }
    }
    parse_diskstats(&fs::read_to_string("/proc/diskstats")?, &disks)
}

fn parse_diskstats(content: &str, disks: &[String]) -> Result<Vec<DiskStats>, Box<dyn Error>> {
    const SECTOR: u64 = 512; // toujours 512 dans /proc/diskstats
    let mut stats = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 13 {
            return Err("unexpected /proc/diskstats format".into());
        }
        if !disks.iter().any(|disk| disk == fields[2]) {
            continue;
        }
        stats.push(DiskStats {
            device: fields[2].to_string(),
            read_bytes: fields[5].parse::<u64>()? * SECTOR,
            written_bytes: fields[9].parse::<u64>()? * SECTOR,
            busy_ms: fields[12].parse()?,
        });
    }
    Ok(stats)
}

// --- eBPF : latence, requêtes, erreurs ---

pub struct DiskIoMetrics {
    pub requests: [u64; OPS.len()],
    pub latency: Vec<Histogram>, // même ordre que OPS
    pub errors: u64,
    /// (blk_status_t, total)
    pub errors_by_status: Vec<(u32, u64)>,
}

pub struct DiskIoCollector {
    module: EbpfModule,
}

impl DiskIoCollector {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self { module: EbpfModule::load("disk/disk_latency.bpf.o")? })
    }

    pub fn collect(&self) -> Result<DiskIoMetrics, Box<dyn Error>> {
        let request_map = self.module.map("disk_io_requests")?;
        let hist_map = self.module.map("disk_io_latency_hist")?;
        let sum_map = self.module.map("disk_io_latency_sum_ns")?;

        let mut requests = [0; OPS.len()];
        let mut latency = Vec::new();
        for (op, total) in requests.iter_mut().enumerate() {
            [*total] = read_percpu(&request_map, &(op as u32).to_ne_bytes())?;
            latency.push(read_histogram(&hist_map, &sum_map, op as u32)?);
        }

        let [errors] = read_percpu(&self.module.map("disk_io_errors_total")?, &0u32.to_ne_bytes())?;
        let status_map = self.module.map("disk_io_errors_by_status")?;
        let mut errors_by_status = Vec::new();
        if errors > 0 {
            for key in status_map.keys() {
                let [total] = read_percpu(&status_map, &key)?;
                if total > 0 {
                    errors_by_status.push((u32::from_ne_bytes(key.as_slice().try_into()?), total));
                }
            }
        }

        Ok(DiskIoMetrics { requests, latency, errors, errors_by_status })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_whole_disks_and_converts_sectors() {
        let text = " 259 0 nvme0n1 10 0 200 5 20 0 400 6 0 77 11 0 0 0 0 1 1\n 259 1 nvme0n1p1 1 0 8 0 0 0 0 0 0 1 1\n";
        // la deuxième ligne n'a que 14 champs (anciens noyaux) : acceptée puis filtrée
        let stats = parse_diskstats(text, &["nvme0n1".to_string()]).unwrap();
        assert_eq!(
            stats,
            [DiskStats {
                device: "nvme0n1".into(),
                read_bytes: 102_400,
                written_bytes: 204_800,
                busy_ms: 77,
            }]
        );
    }
}
