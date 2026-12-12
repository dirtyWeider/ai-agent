use super::*;
use anyhow::bail;
use std::collections::VecDeque;
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub rule: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    id: String,
    metric: Option<String>,
    event: Option<String>,
    operator: Option<String>,
    value: Option<f64>,
    severity: String,
    count: Option<usize>,
    group_by: Option<String>,
    duration: Option<String>,
    window: Option<String>,
    cooldown: Option<String>,
}
pub fn seconds(s: &str) -> Result<u64> {
    let mult = match s.as_bytes().last() {
        Some(b's') => 1,
        Some(b'm') => 60,
        Some(b'h') => 3600,
        Some(b'd') => 86400,
        _ => bail!("invalid duration"),
    };
    let x: u64 = s[..s.len() - 1].parse()?;
    ensure!(x <= 31536000);
    Ok(x * mult)
}
fn sec(s: &Option<String>, d: u64) -> u64 {
    s.as_deref().and_then(|x| seconds(x).ok()).unwrap_or(d)
}
impl Rules {
    pub fn parse(s: &str) -> Result<Self> {
        let r: Self = toml::from_str(s)?;
        let mut ids = std::collections::HashSet::new();
        ensure!(r.rule.len() <= 256);
        for a in &r.rule {
            ensure!(
                !a.id.is_empty()
                    && ids.insert(&a.id)
                    && a.metric.is_some() != a.event.is_some()
                    && matches!(a.severity.as_str(), "warning" | "critical" | "info"),
                "invalid rule {}",
                a.id
            );
            for t in [&a.duration, &a.window, &a.cooldown].into_iter().flatten() {
                seconds(t)?;
            }
            ensure!(
                (1..=256).contains(&a.count.unwrap_or(1))
                    && (a.count.is_none() || a.window.is_some())
            );
            match a.operator.as_deref() {
                None if a.event.is_some() => (),
                Some("changed") => (),
                Some("gt" | "gte" | "lt" | "lte" | "eq" | "ne" | "increase" | "decrease")
                    if a.value.is_some_and(f64::is_finite) => {}
                _ => bail!("bad operator or threshold {}", a.id),
            }
        }
        Ok(r)
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Track {
    prev: Option<f64>,
    since: Option<u64>,
    active: bool,
    until: u64,
    last: u64,
    hits: VecDeque<u64>,
    group: String,
    id: String,
}
#[derive(Serialize, Deserialize, Default)]
pub struct Engine {
    states: Map<String, Track>,
    pub models: Map<String, Profile>,
}
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Event {
    #[serde(default)]
    pub metric: Option<Metric>,
    #[serde(default)]
    pub detector: String,
    #[serde(default)]
    pub version: u8,
    pub id: String,
    pub timestamp: u64,
    pub rule: String,
    pub severity: String,
    pub state: String,
    pub group: String,
    pub value: f64,
}
pub fn event(r: &str, level: &str, state: &str, g: &str, v: f64) -> Event {
    Event {
        metric: None,
        detector: "rule".into(),
        version: 2,
        id: uuid(),
        timestamp: now(),
        rule: r.into(),
        severity: level.into(),
        state: state.into(),
        group: g.into(),
        value: v,
    }
}
impl Engine {
    pub fn run(&mut self, rules: &Rules, b: &mut Vec<Metric>, a: &Analysis, t: u64) -> Vec<Event> {
        let mut result = vec![];
        self.states.retain(|_, s| {
            t.saturating_sub(s.last) < 86400 && rules.rule.iter().any(|r| r.id == s.id)
        });
        for r in &rules.rule {
            let win = sec(&r.window, 5);
            for s in self
                .states
                .values_mut()
                .filter(|s| s.id == r.id && r.event.is_some())
            {
                if t.saturating_sub(s.last) > win {
                    if s.active {
                        result.push(event(&r.id, &r.severity, "resolved", &s.group, 0.))
                    }
                    s.active = false;
                    s.since = None;
                    s.hits.clear()
                }
            }
            for m in b
                .iter()
                .filter(|m| Some(&m.name) == r.metric.as_ref().or(r.event.as_ref()))
            {
                if r.metric.as_deref() == Some("cpu.usage")
                    && m.labels.contains_key("core")
                    && r.group_by.is_none()
                {
                    continue;
                }
                let g = if let Some(k) = &r.group_by {
                    let Some(v) = m.labels.get(k) else { continue };
                    v.clone()
                } else {
                    m.key()
                };
                let key = format!("{}:{g}", r.id);
                if self.states.len() >= 2048 && !self.states.contains_key(&key) {
                    continue;
                }
                let s = self.states.entry(key).or_default();
                s.last = t;
                s.group = g.clone();
                s.id = r.id.clone();
                let before = result.len();
                let x = m.value;
                let v = r.value.unwrap_or(0.);
                let prev = s.prev.replace(x);
                let mut ok = match r.operator.as_deref() {
                    Some("gt") => x > v,
                    Some("lt") => x < v,
                    Some("gte") => x >= v,
                    Some("lte") => x <= v,
                    Some("eq") => x == v,
                    Some("ne") => x != v,
                    Some("changed") => prev.is_some_and(|p| x != p),
                    Some("increase") => prev.is_some_and(|p| x - p >= v),
                    Some("decrease") => prev.is_some_and(|p| p - x >= v),
                    _ => true,
                };
                if let Some(count) = r.count {
                    s.hits.retain(|h| t.saturating_sub(*h) <= win);
                    if ok {
                        for _ in 0..if r.event.is_some() {
                            (x as usize).min(count)
                        } else {
                            1
                        } {
                            if s.hits.len() == count {
                                s.hits.pop_front();
                            }
                            s.hits.push_back(t)
                        }
                    }
                    ok = s.hits.len() >= count
                }
                if !ok {
                    s.since = None;
                    if s.active {
                        result.push(event(&r.id, &r.severity, "resolved", &g, x));
                        s.active = false
                    }
                } else if t.saturating_sub(*s.since.get_or_insert(t)) >= sec(&r.duration, 0)
                    && !s.active
                    && t >= s.until
                {
                    s.active = true;
                    s.until = t + sec(&r.cooldown, 60);
                    result.push(event(&r.id, &r.severity, "firing", &g, x))
                }
                if result.len() > before {
                    result.last_mut().unwrap().metric = Some(m.clone());
                }
            }
        }
        if a.statistics || a.machine_learning {
            let freeze = self.states.values().any(|s| s.active);
            self.models.retain(|_, p| t.saturating_sub(p.last) < 86400);
            let mut extra = vec![];
            for m in b.iter().filter(|m| m.analyze) {
                let k = m.key();
                if self.models.len() >= 512 && !self.models.contains_key(&k) {
                    continue;
                }
                let p = self.models.entry(k.clone()).or_default();
                let score = p.observe(m.value, t, freeze, a.learning_period_days * 86400);
                if a.machine_learning && p.window.len() >= 12 {
                    extra.push(Metric::new("anomaly.score", score, "ratio").tag("series", &k));
                    if score >= 0.8 && t >= p.alert {
                        result.push(event("anomaly", "warning", "firing", &k, score));
                        p.alert = t + 600
                    }
                }
                if a.statistics && p.trend && p.rate > 0. {
                    if m.name == "disk.usage" {
                        extra.push(
                            Metric::new(
                                "forecast.disk_full",
                                (100. - m.value).max(0.) / p.rate,
                                "s",
                            )
                            .tag("series", &k),
                        )
                    }
                    if m.name == "memory.usage" {
                        extra.push(Metric::new("memory.growing", 1., "bool"))
                    }
                }
            }
            b.extend(extra)
        }
        result
    }
}
pub trait AnomalyDetector {
    fn observe(&mut self, x: f64, t: u64, freeze: bool, warm: u64) -> f64;
}
#[derive(Default, Serialize, Deserialize)]
pub struct Profile {
    window: VecDeque<(u64, f64)>,
    last: u64,
    first: u64,
    alert: u64,
    ewma: f64,
    mean: f64,
    variance: f64,
    stddev: f64,
    z: f64,
    rate: f64,
    trend: bool,
}
impl AnomalyDetector for Profile {
    fn observe(&mut self, x: f64, t: u64, freeze: bool, warm: u64) -> f64 {
        self.last = t;
        let n = self.window.len();
        let mut score = 0.;
        if n == 0 {
            self.first = t;
            self.ewma = x
        } else {
            let mut xs: Vec<_> = self.window.iter().map(|p| p.1).collect();
            self.mean = xs.iter().sum::<f64>() / n as f64;
            self.variance = xs.iter().map(|v| (v - self.mean).powi(2)).sum::<f64>() / n as f64;
            self.stddev = self.variance.sqrt();
            let floor = self.mean.abs() * 0.02 + 0.01;
            self.z = (x - self.mean) / self.stddev.max(floor);
            let (start, y) = self.window[0];
            self.rate = (x - y) / t.saturating_sub(start).max(1) as f64;
            self.trend =
                n >= 12 && xs.windows(2).filter(|w| w[1] > w[0]).count() * 4 >= 3 * (n - 1);
            xs.sort_by(f64::total_cmp);
            let med = xs[n / 2];
            for v in &mut xs {
                *v = (*v - med).abs()
            }
            xs.sort_by(f64::total_cmp);
            let robust = (x - med).abs() / (1.4826 * xs[n / 2]).max(floor);
            if n >= 12 && t.saturating_sub(self.first) >= warm {
                score = (self.z.abs().min(robust) / 6.).min(1.)
            }
        }
        if !freeze && score < 0.8 {
            if n >= 60 {
                self.window.pop_front();
            }
            self.window.push_back((t, x));
            self.ewma += 0.1 * (x - self.ewma)
        }
        score
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spike() {
        let mut p = Profile::default();
        for t in 0..500 {
            p.observe(12., t, false, 0);
        }
        assert_eq!(p.window.len(), 60);
        assert_eq!(p.observe(99., 501, false, 0), 1.);
        assert_eq!(p.window.back().unwrap().1, 12.)
    }
}
