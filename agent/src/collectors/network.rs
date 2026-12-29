use std::error::Error;
use std::fs;

use libbpf_rs::MapCore;

use crate::ebpf::{read_percpu, EbpfModule};

pub struct TcpMetrics {
    /// Total depuis le chargement du programme eBPF.
    pub retransmissions: u64,
    /// (port du service, total)
    pub by_port: Vec<(u16, u64)>,
}

pub struct TcpCollector {
    module: EbpfModule,
}

impl TcpCollector {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self { module: EbpfModule::load("network/network.bpf.o")? })
    }

    pub fn collect(&self) -> Result<TcpMetrics, Box<dyn Error>> {
        // PERCPU_ARRAY[1] : une seule case, à l'index 0
        let total = self.module.map("tcp_retransmission")?;
        let [retransmissions] = read_percpu(&total, &0u32.to_ne_bytes())?;

        let ports = self.module.map("tcp_retransmission_by_port")?;
        let mut by_port = Vec::new();
        for key in ports.keys() {
            let port = u16::from_ne_bytes(key.as_slice().try_into()?);
            let [total] = read_percpu(&ports, &key)?;
            by_port.push((port, total));
        }

        Ok(TcpMetrics { retransmissions, by_port })
    }
}

// --- /proc/net/dev : débit par interface ---

#[derive(Debug, PartialEq)]
pub struct InterfaceStats {
    pub device: String,
    pub rx: DirectionStats,
    pub tx: DirectionStats,
}

#[derive(Debug, PartialEq)]
pub struct DirectionStats {
    pub bytes: u64,
    pub errors: u64,
    pub drops: u64,
}

pub fn collect_interfaces() -> Result<Vec<InterfaceStats>, Box<dyn Error>> {
    parse_net_dev(&fs::read_to_string("/proc/net/dev")?)
}

fn parse_net_dev(content: &str) -> Result<Vec<InterfaceStats>, Box<dyn Error>> {
    let mut interfaces = Vec::new();
    for line in content.lines().skip(2) {
        let (device, values) = line.split_once(':').ok_or("unexpected /proc/net/dev format")?;
        let device = device.trim();
        // veth* : une interface jetable par conteneur, le trafic est déjà
        // visible sur le bridge
        if device.starts_with("veth") {
            continue;
        }
        // rx: bytes packets errs drop fifo frame compressed multicast
        // tx: bytes packets errs drop ...
        let v = values
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()?;
        if v.len() < 12 {
            return Err("unexpected /proc/net/dev format".into());
        }
        interfaces.push(InterfaceStats {
            device: device.to_string(),
            rx: DirectionStats { bytes: v[0], errors: v[2], drops: v[3] },
            tx: DirectionStats { bytes: v[8], errors: v[10], drops: v[11] },
        });
    }
    Ok(interfaces)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_interfaces_and_skips_veth() {
        let text = "Inter-| Receive | Transmit\n face |bytes ...\n  eth0: 100 2 3 4 0 0 0 0 200 5 6 7 0 0 0 0\nveth1a: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n";
        assert_eq!(
            parse_net_dev(text).unwrap(),
            [InterfaceStats {
                device: "eth0".into(),
                rx: DirectionStats { bytes: 100, errors: 3, drops: 4 },
                tx: DirectionStats { bytes: 200, errors: 6, drops: 7 },
            }]
        );
    }
}
