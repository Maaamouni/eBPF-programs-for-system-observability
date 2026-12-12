use std::fs;

pub struct CpuMetrics {
    pub cpu_usage: u64,
    pub core: u64,
    pub cpu_logiciel: u32,
}
// Result<T, E> pour gerer les erreurs.
// enum Result<T, E>{Ok(T), Err(E)}
//
pub fn collect_cpu() -> Result<CpuMetrics, Box<dyn std::error::Error>> {
    
}
