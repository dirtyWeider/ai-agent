use super::*;
use std::collections::VecDeque;
#[derive(Default, Serialize, Deserialize)]
pub struct Trends {
    series: Map<String, VecDeque<(u64, f64)>>,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Forecast {
    pub version: u8,
    pub series: String,
    pub current: f64,
    pub rate_per_second: f64,
    pub threshold: Option<f64>,
    pub eta_seconds: Option<f64>,
    pub history_seconds: u64,
    pub points: usize,
    pub quality: f64,
    pub reason: String,
    pub finding: String,
}
impl Trends {
    pub fn update(&mut self, b: &[Metric], t: u64) -> Vec<Forecast> {
        self.series
            .retain(|_, q| q.back().is_some_and(|p| p.0 <= t && t - p.0 < 7200));
        for m in b.iter().filter(|m| {
            matches!(
                m.name.as_str(),
                "disk.usage"
                    | "disk.inodes"
                    | "memory.usage"
                    | "disk.latency"
                    | "syslog.errors"
                    | "network.RetransSegs_rate"
                    | "network.rx_errors_rate"
                    | "network.tx_dropped_rate"
                    | "process.rss"
            )
        }) {
            let key = m.key();
            if !self.series.contains_key(&key)
                && self.series.len() >= if m.source == "process" { 48 } else { 96 }
            {
                continue;
            }
            let q = self.series.entry(key).or_default();
            if let Some(last) = q.back_mut() {
                if last.0 / 60 == t / 60 {
                    last.1 += 0.2 * (m.value - last.1);
                    continue;
                }
            }
            if q.len() >= 120 {
                q.pop_front();
            }
            q.push_back((t, m.value))
        }
        self.series
            .iter()
            .map(|(k, q)| {
                let n = q.len() as f64;
                let (end, current) = q[q.len() - 1];
                let duration = end - q[0].0;
                let mx = q.iter().map(|p| (p.0 - q[0].0) as f64).sum::<f64>() / n;
                let my = q.iter().map(|p| p.1).sum::<f64>() / n;
                let (mut xx, mut yy, mut xy) = (0., 0., 0.);
                for (t, v) in q {
                    let x = (t - q[0].0) as f64 - mx;
                    let y = v - my;
                    xx += x * x;
                    yy += y * y;
                    xy += x * y
                }
                let quality = (xy * xy / (xx * yy).max(1e-12)).clamp(0., 1.);
                let slope = xy / xx.max(1.);
                // Median of half-window slopes limits the influence of isolated jumps.
                let lag = q.len() / 2;
                let mut slopes: Vec<_> = (lag..q.len())
                    .filter_map(|j| {
                        let (t0, y0) = q[j - lag];
                        let (t1, y1) = q[j];
                        (t1 > t0).then(|| (y1 - y0) / (t1 - t0) as f64)
                    })
                    .collect();
                slopes.sort_by(f64::total_cmp);
                let rate = if slopes.is_empty() {
                    slope
                } else {
                    0.25 * slope + 0.75 * slopes[slopes.len() / 2]
                };
                let threshold = (k.starts_with("disk:disk.usage")
                    || k.starts_with("disk:disk.inodes")
                    || k.starts_with("memory:memory.usage"))
                .then_some(100.);
                let reason = if n < 8. || duration < 360 {
                    "insufficient_history"
                } else if rate <= 0. {
                    "not_growing"
                } else if quality < 0.7 {
                    "unstable_trend"
                } else if threshold.is_none() {
                    "no_absolute_threshold"
                } else {
                    ""
                };
                let finding = if n >= 8. && duration >= 360 && rate > 0. && quality >= 0.7 {
                    if k.starts_with("process:") && current - q[0].1 > 5. {
                        "possible_memory_leak"
                    } else if k.contains("latency") {
                        "latency_growth"
                    } else if k.starts_with("network:") {
                        "network_degradation"
                    } else {
                        "growth"
                    }
                } else {
                    "unknown"
                };
                Forecast {
                    version: 1,
                    series: k.clone(),
                    current,
                    rate_per_second: rate,
                    threshold,
                    eta_seconds: threshold
                        .filter(|_| reason.is_empty())
                        .map(|x| ((x - current) / rate).max(0.)),
                    history_seconds: duration,
                    points: q.len(),
                    quality,
                    reason: reason.into(),
                    finding: finding.into(),
                }
            })
            .collect()
    }
}
