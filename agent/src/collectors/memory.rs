use std::fs;

pub struct MemoryMetrics {
    pub mem_available_kb: u64,
    pub psi_some_avg10: f64,
    pub psi_full_avg10: f64,
}

pub fn collect_memory() -> Result<MemoryMetrics, Box<dyn std::error::Error>> {
    // Read /proc/meminfo
    let meminfo = fs::read_to_string("/proc/meminfo")?;

    let mem_available_kb = meminfo
        .lines()
        .find(|line| line.starts_with("MemAvailable:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("MemAvailable not found")?
        .parse::<u64>()?;

    // Read /proc/pressure/memory
    // PSI peut être désactivé (CONFIG_PSI=n ou psi=0) : dans ce cas on garde
    // MemAvailable au lieu de faire échouer toute la collecte.
    let (psi_some_avg10, psi_full_avg10) = match fs::read_to_string("/proc/pressure/memory") {
        Ok(pressure) => (parse_psi(&pressure, "some")?, parse_psi(&pressure, "full")?),
        Err(_) => (0.0, 0.0),
    };

    Ok(MemoryMetrics {
        mem_available_kb,
        psi_some_avg10,
        psi_full_avg10,
    })
}

fn parse_psi(
    content: &str,
    category: &str,
) -> Result<f64, Box<dyn std::error::Error>> {
    let line = content
        .lines()
        .find(|line| line.starts_with(category))
        .ok_or("PSI category not found")?;

    let value = line
        .split_whitespace()
        .find(|field| field.starts_with("avg10="))
        .ok_or("avg10 not found")?
        .trim_start_matches("avg10=")
        .parse::<f64>()?;

    Ok(value)
}

