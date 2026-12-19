mod collectors;
mod metrics;

use axum::{
    extract::State,
    routing::get,
    Router,
};

use std::sync::Arc;
use tokio::time::{interval, Duration};
// for modules
use metrics::registry::Metrics;

async fn get_metrics(
    State(metrics): State<Arc<Metrics>>,
) -> String {
    metrics.encode().unwrap_or_default()
}

#[tokio::main]
async fn main() {
    let metrics = Arc::new(Metrics::new());

    // Background collector
    let collector_metrics = Arc::clone(&metrics);

    tokio::spawn(async move {
        let mut timer = interval(Duration::from_secs(2));
        let mut previous_cpu = None;

        loop {
            timer.tick().await;

            match collectors::memory::collect_memory() {
                Ok(data) => collector_metrics.update_memory(&data),
                Err(error) => eprintln!("Memory collection error: {error}"),
            }

            match collectors::cpu::collect_cpu(previous_cpu) {
                Ok(data) => {
                    collector_metrics.update_cpu(&data);
                    previous_cpu = Some(data.sample);
                }
                Err(error) => eprintln!("CPU collection error: {error}"),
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
