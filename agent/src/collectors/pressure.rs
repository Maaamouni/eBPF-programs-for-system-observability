use std::error::Error;
use std::fs;

/// PSI : % du temps où des tâches ont attendu une ressource (10 dernières s).
/// some = au moins une tâche bloquée, full = toutes les tâches bloquées.
pub struct Pressure {
    pub some_avg10: f64,
    pub full_avg10: f64,
}

/// `resource` : "cpu", "io" ou "memory". None si PSI est désactivé
/// (CONFIG_PSI=n ou psi=0).
pub fn collect_pressure(resource: &str) -> Result<Option<Pressure>, Box<dyn Error>> {
    match fs::read_to_string(format!("/proc/pressure/{resource}")) {
        Ok(content) => Ok(Some(Pressure {
            some_avg10: parse_psi(&content, "some")?,
            full_avg10: parse_psi(&content, "full")?,
        })),
        Err(_) => Ok(None),
    }
}

fn parse_psi(content: &str, category: &str) -> Result<f64, Box<dyn Error>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_some_and_full() {
        let text = "some avg10=2.94 avg60=2.43 avg300=1.76 total=1\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_psi(text, "some").unwrap(), 2.94);
        assert_eq!(parse_psi(text, "full").unwrap(), 0.5);
    }
}
