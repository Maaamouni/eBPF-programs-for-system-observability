use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use prometheus::core::{Collector, Desc};
use prometheus::proto;

use crate::ebpf::Histogram;

/// Histogramme Prometheus rempli avec les totaux d'une map eBPF.
///
/// Le type Histogram de la bibliothèque n'accepte que des observations une par
/// une ; ici le noyau a déjà rangé les mesures en buckets log2, on les recopie.
#[derive(Clone)]
pub struct BpfHistogram {
    desc: Desc,
    label: Option<&'static str>,
    /// Durée en secondes d'une unité de bucket (1e-6 pour µs, 1e-3 pour ms).
    unit: f64,
    series: Arc<Mutex<BTreeMap<&'static str, Histogram>>>,
}

impl BpfHistogram {
    pub fn new(name: &str, help: &str, label: Option<&'static str>, unit: f64) -> Self {
        let labels = label.iter().map(|l| l.to_string()).collect();
        Self {
            desc: Desc::new(name.into(), help.into(), labels, HashMap::new()).unwrap(),
            label,
            unit,
            series: Arc::default(),
        }
    }

    /// `label_value` est ignoré si l'histogramme n'a pas de label.
    pub fn set(&self, label_value: &'static str, histogram: Histogram) {
        self.series.lock().unwrap().insert(label_value, histogram);
    }

    fn metric(&self, label_value: &str, data: &Histogram) -> proto::Metric {
        let mut cumulative = 0;
        let mut buckets = Vec::new();
        // Le bucket i contient [2^i, 2^(i+1)[. Le dernier est ouvert : il n'est
        // compté que dans +Inf, ajouté automatiquement par l'encodeur.
        for (slot, count) in data.slots.iter().enumerate().take(data.slots.len() - 1) {
            cumulative += count;
            let mut bucket = proto::Bucket::default();
            bucket.set_upper_bound(2f64.powi(slot as i32 + 1) * self.unit);
            bucket.set_cumulative_count(cumulative);
            buckets.push(bucket);
        }

        let mut histogram = proto::Histogram::default();
        histogram.set_bucket(buckets);
        histogram.set_sample_count(data.slots.iter().sum());
        histogram.set_sample_sum(data.sum_ns as f64 / 1e9);

        let labels = self.label.iter().map(|name| {
            let mut pair = proto::LabelPair::default();
            pair.set_name(name.to_string());
            pair.set_value(label_value.to_string());
            pair
        });
        let mut metric = proto::Metric::from_label(labels.collect());
        metric.set_histogram(histogram);
        metric
    }
}

impl Collector for BpfHistogram {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }

    fn collect(&self) -> Vec<proto::MetricFamily> {
        let series = self.series.lock().unwrap();
        let mut family = proto::MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(proto::MetricType::HISTOGRAM);
        family.set_metric(series.iter().map(|(label, data)| self.metric(label, data)).collect());
        vec![family]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::{Encoder, Registry, TextEncoder};

    #[test]
    fn encodes_cumulative_buckets_in_seconds() {
        let histogram = BpfHistogram::new("t_seconds", "test", Some("op"), 1e-6);
        let registry = Registry::new();
        registry.register(Box::new(histogram.clone())).unwrap();

        let mut slots = [0u64; 32];
        slots[0] = 1; // < 2 µs
        slots[2] = 3; // [4, 8[ µs
        slots[31] = 1; // hors échelle : seulement dans +Inf
        histogram.set("read", Histogram { slots, sum_ns: 2_000_000_000 });

        let mut out = Vec::new();
        TextEncoder::new().encode(&registry.gather(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        for line in [
            "t_seconds_bucket{op=\"read\",le=\"0.000002\"} 1\n",
            "t_seconds_bucket{op=\"read\",le=\"0.000008\"} 4\n",
            "t_seconds_bucket{op=\"read\",le=\"+Inf\"} 5\n",
            "t_seconds_count{op=\"read\"} 5\n",
            "t_seconds_sum{op=\"read\"} 2\n",
        ] {
            assert!(text.contains(line), "missing {line} in\n{text}");
        }
    }
}
