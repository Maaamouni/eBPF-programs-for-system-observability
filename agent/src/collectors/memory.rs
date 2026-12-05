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
    let pressure = fs::read_to_string("/proc/pressure/memory")?;

    let psi_some_avg10 = parse_psi(&pressure, "some")?;
    let psi_full_avg10 = parse_psi(&pressure, "full")?;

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

