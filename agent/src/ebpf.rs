//! Chargeur eBPF commun à tous les collecteurs.
//!
//! open  : lit le fichier .bpf.o
//! load  : le noyau vérifie le programme et crée les maps
//! attach: branche chaque programme sur le tracepoint indiqué dans SEC("...")

use std::error::Error;
use std::path::PathBuf;

use libbpf_rs::{Link, Map, MapCore, MapFlags, Object, ObjectBuilder};

pub struct EbpfModule {
    // Tant que les Link existent, les programmes restent attachés.
    // Les supprimer (drop) les détache du noyau.
    _links: Vec<Link>,
    object: Object,
}

impl EbpfModule {
    /// `name` est relatif au dossier ebpf/, ex : "network/network.bpf.o".
    pub fn load(name: &str) -> Result<Self, Box<dyn Error>> {
        let path = object_dir().join(name);
        if !path.exists() {
            return Err(format!("{} not found, run `make` in ebpf/", path.display()).into());
        }

        let object = ObjectBuilder::default().open_file(&path)?.load()?;

        let mut links = Vec::new();
        for program in object.progs_mut() {
            links.push(program.attach()?);
        }

        Ok(Self { _links: links, object })
    }

    pub fn map(&self, name: &str) -> Result<Map<'_>, Box<dyn Error>> {
        self.object
            .maps()
            .find(|map| map.name() == name)
            .ok_or_else(|| format!("eBPF map {name} not found").into())
    }
}

/// Dossier des .bpf.o : KESTREL_EBPF_DIR, sinon ../ebpf à côté de agent/.
fn object_dir() -> PathBuf {
    std::env::var_os("KESTREL_EBPF_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../ebpf")))
}

/// Lit une valeur faite de N compteurs u64 dans une map PERCPU et additionne
/// les copies de chaque CPU. Une clé absente vaut 0.
pub fn read_percpu<const N: usize>(map: &Map, key: &[u8]) -> Result<[u64; N], Box<dyn Error>> {
    match map.lookup_percpu(key, MapFlags::ANY)? {
        Some(values) => sum_percpu(&values),
        None => Ok([0; N]),
    }
}

fn sum_percpu<const N: usize>(values: &[Vec<u8>]) -> Result<[u64; N], Box<dyn Error>> {
    let mut totals = [0; N];
    for value in values {
        if value.len() != N * 8 {
            return Err(format!("map value is {} bytes, expected {}", value.len(), N * 8).into());
        }
        for (total, bytes) in totals.iter_mut().zip(value.chunks_exact(8)) {
            *total += u64::from_ne_bytes(bytes.try_into()?);
        }
    }
    Ok(totals)
}

/// MAX_SLOTS dans les programmes eBPF
const MAX_SLOTS: usize = 32;

/// Histogramme log2 : slots[i] compte les mesures dans [2^i, 2^(i+1)[.
pub struct Histogram {
    pub slots: [u64; MAX_SLOTS],
    pub sum_ns: u64,
}

/// `index` : numéro de l'histogramme quand la map en contient plusieurs.
pub fn read_histogram(slots: &Map, sums: &Map, index: u32) -> Result<Histogram, Box<dyn Error>> {
    let mut histogram = Histogram { slots: [0; MAX_SLOTS], sum_ns: 0 };
    let first = index * MAX_SLOTS as u32;
    for (key, slot) in (first..).zip(histogram.slots.iter_mut()) {
        [*slot] = read_percpu(slots, &key.to_ne_bytes())?;
    }
    [histogram.sum_ns] = read_percpu(sums, &index.to_ne_bytes())?;
    Ok(histogram)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_every_cpu() {
        // 2 compteurs par valeur, 3 CPU
        let values: Vec<Vec<u8>> = [[12u64, 100], [7, 0], [3, 1]]
            .iter()
            .map(|cpu| cpu.iter().flat_map(|v| v.to_ne_bytes()).collect())
            .collect();
        assert_eq!(sum_percpu(&values).unwrap(), [22, 101]);
    }

    #[test]
    fn rejects_values_of_the_wrong_size() {
        assert!(sum_percpu::<1>(&[vec![0; 4]]).is_err());
    }
}
