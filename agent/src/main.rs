mod collectors;
mod ebpf;
mod metrics;

use axum::{
    extract::State,
    routing::get,
    Router,
};

use std::error::Error;
use std::sync::Arc;
use tokio::time::{interval, Duration};
// for modules
use metrics::registry::Metrics;
use collectors::{cpu, disk, memory, network, pressure};

async fn get_metrics(
    State(metrics): State<Arc<Metrics>>,
) -> String {
    metrics.encode().unwrap_or_default()
}

/// Garde le collecteur eBPF s'il se charge. Sinon (pas root, noyau trop
/// ancien...) on l'affiche et l'agent continue avec les autres.
fn enable<T>(
    metrics: &Metrics,
    program: &str,
    collector: Result<T, Box<dyn Error>>,
    register: fn(&Metrics),
) -> Option<T> {
    metrics.set_ebpf_loaded(program, collector.is_ok());
    match collector {
        Ok(collector) => {
            register(metrics);
            Some(collector)
        }
        Err(error) => {
            eprintln!("eBPF program {program} disabled (root required?): {error}");
            None
        }
    }
}

/// Une lecture qui échoue ne doit pas arrêter les autres.
fn report<T>(name: &str, result: Result<T, Box<dyn Error>>, update: impl FnOnce(T)) {
    match result {
        Ok(data) => update(data),
        Err(error) => eprintln!("{name} collection error: {error}"),
    }
}

#[tokio::main]
async fn main() {
    let metrics = Arc::new(Metrics::new());

    // eBPF demande les droits root. Sans eux, on garde les métriques /proc.
    let runq = enable(&metrics, "cpu", cpu::RunqCollector::new(), Metrics::register_runq);
    let process = enable(&metrics, "cpu_usage", cpu::ProcessCollector::new(), Metrics::register_process);
    let disk_io = enable(&metrics, "disk_latency", disk::DiskIoCollector::new(), Metrics::register_disk_io);
    let reclaim = enable(&metrics, "memory", memory::ReclaimCollector::new(), Metrics::register_reclaim);
    let oom = enable(&metrics, "oom_monitor", memory::OomCollector::new(), Metrics::register_oom);
    let tcp = enable(&metrics, "network", network::TcpCollector::new(), Metrics::register_tcp);

    // Background collector
    let m = Arc::clone(&metrics);

    tokio::spawn(async move {
        let mut timer = interval(Duration::from_secs(2));
        let mut previous_cpu = None;

        loop {
            timer.tick().await;

            // /proc et /sys
            report("Memory", memory::collect_memory(), |data| m.update_memory(&data));
            report("CPU", cpu::collect_cpu(previous_cpu), |data| {
                m.update_cpu(&data);
                previous_cpu = Some(data.sample);
            });
            for resource in ["cpu", "memory", "io"] {
                report("Pressure", pressure::collect_pressure(resource), |data| {
                    if let Some(data) = data {
                        m.update_pressure(resource, &data);
                    }
                });
            }
            report("Disk", disk::collect_diskstats(), |data| m.update_diskstats(&data));
            report("Network", network::collect_interfaces(), |data| m.update_interfaces(&data));

            // Maps eBPF
            if let Some(c) = &runq {
                report("Run queue", c.collect(), |data| m.update_runq(data));
            }
            if let Some(c) = &process {
                report("Process", c.collect(), |data| m.update_process(data));
            }
            if let Some(c) = &disk_io {
                report("Disk I/O", c.collect(), |data| m.update_disk_io(data));
            }
            if let Some(c) = &reclaim {
                report("Reclaim", c.collect(), |data| m.update_reclaim(&data));
            }
            if let Some(c) = &oom {
                report("OOM", c.collect(), |data| m.update_oom(&data));
            }
            if let Some(c) = &tcp {
                report("TCP", c.collect(), |data| m.update_tcp(&data));
            }
        }
    });

    let app = Router::new()
        .route("/metrics", get(get_metrics))
        .with_state(metrics);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:9100")
        .await
        .unwrap();

    println!("Kestrel listening on port 9100");

    axum::serve(listener, app).await.unwrap();
}
