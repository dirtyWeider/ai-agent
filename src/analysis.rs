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
    #[serde(default)]
    resource: String,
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
#[serde(default)]
pub struct Engine {
    pub paused: bool,
    pub forests: Map<String, ml::Forest>,
    repeated: Map<String, (u64, u32)>,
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
    pub fn refresh(&self, c: &mut correlation::Correlator, t: u64) {
        for s in self.states.values().filter(|s| s.active && s.last == t) {
            if let Some(i) = c.active.get_mut(&s.resource) {
                i.last_seen = t
            }
        }
    }
    pub fn reset(&mut self) {
        self.models.clear();
        self.forests.clear();
        self.repeated.clear()
    }
    pub fn run(&mut self, rules: &Rules, b: &mut Vec<Metric>, a: &Analysis, t: u64) -> Vec<Event> {
        let mut result = vec![];
        self.states.retain(|_, s| {
            t.saturating_sub(s.last) < 86400
                && s.last <= t
                && rules.rule.iter().any(|r| r.id == s.id)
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
                if self.states.len() >= if r.severity == "critical" { 2048 } else { 1984 }
                    && !self.states.contains_key(&key)
                {
                    continue;
                }
                let s = self.states.entry(key).or_default();
                s.last = t;
                s.resource = correlation::resource(m);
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
        let warm = a.learning_period_days * 86400;
        let frozen: std::collections::BTreeSet<_> = self
            .states
            .values()
            .filter(|s| s.active)
            .map(|s| s.resource.clone())
            .collect();
        let freeze = |k: &str| {
            self.paused
                || frozen.contains(k)
                || frozen.contains(k.split('|').next().unwrap())
                || (k == "security" && frozen.iter().any(|x| x.starts_with("ssh")))
        };
        let mut extra = vec![];
        let mut drift = Vec::new();
        let mut scores: Map<String, f64> = Map::new();
        let mut candidates = vec![];
        let (threshold, repeats, factor) = match a.sensitivity.as_str() {
            "high" => (0.70, 2, 0.5),
            "low" => (0.92, 5, 2.),
            _ => (0.8, 3, 1.),
        };
        self.models.retain(|_, p| p.last <= t && t - p.last < 86400);
        let mut processes = self
            .models
            .keys()
            .filter(|k| k.starts_with("process:"))
            .count();
        let stats = a.statistics || a.machine_learning && a.ml.algorithm != "half_space_trees";
        if stats {
            for m in b.iter().filter(|m| m.analyze && m.value.is_finite()) {
                let key = m.key();
                let resource = correlation::resource(m);
                if !self.models.contains_key(&key) {
                    if self.models.len() >= 512 || m.source == "process" && processes >= 96 {
                        continue;
                    }
                    if m.source == "process" {
                        processes += 1
                    }
                }
                let p = self.models.entry(key.clone()).or_default();
                let score = p.observe(m.value, t, freeze(&resource), warm);
                let minimum: f64 = match m.unit.as_str() {
                    "percent" if m.source == "process" => 5.,
                    "percent" => 2.,
                    "MiB" => 5.,
                    "B/s" => 32768.,
                    "ms" => 2.,
                    _ => 1.,
                };
                let background = m.labels.get("name").is_some_and(|n| {
                    n.starts_with("kworker") || n.starts_with("rcu_") || n.starts_with("ai-monitor")
                });
                if m.source != "process"
                    && m.source != "agent"
                    && p.learned > 0
                    && t.saturating_sub(p.first) >= warm.max(86400)
                    && (p.medium - p.long).abs() > (minimum * factor * 4.).max(p.long.abs() * 0.25)
                    && p.trend
                    && t >= p.alert
                    && !freeze(&resource)
                {
                    let mut change = event("regime_change", "info", "firing", &key, m.value);
                    change.metric = Some(m.clone());
                    change.detector = "trend".into();
                    drift.push(change);
                    p.alert = t + 3600;
                }
                let meaningful =
                    (m.value - p.mean).abs() >= minimum * factor * if background { 3. } else { 1. };
                if a.machine_learning && a.ml.algorithm != "half_space_trees" && p.ready(t, warm) {
                    extra.push(Metric::new("anomaly.score", score, "ratio").tag("series", &key));
                    if meaningful && score >= threshold && m.source != "agent" {
                        scores
                            .entry(resource.clone())
                            .and_modify(|v| *v = v.max(score))
                            .or_insert(score);
                        candidates.push((key, m.clone(), score, resource))
                    }
                }
                if p.trend && p.rate > 0. && m.name == "memory.usage" {
                    extra.push(Metric::new("memory.growing", 1., "bool"))
                }
            }
        }
        let mut multi = Map::new();
        self.forests
            .retain(|_, p| p.last <= t && t - p.last < 86400);
        if a.machine_learning && a.ml.algorithm != "statistical" {
            for (k, v) in ml::vectors(b) {
                if self.forests.len() >= 12 && !self.forests.contains_key(&k) {
                    continue;
                }
                let forest = self.forests.entry(k.clone()).or_default();
                if let Some(score) = forest.observe((&v.values, &a.ml), t, freeze(&k), warm) {
                    extra.push(Metric::new("anomaly.hst", score, "ratio").tag("resource", &k));
                    multi.insert(k.clone(), score);
                    if score >= threshold && !scores.contains_key(&k) {
                        candidates.push((v.anchor.key(), v.anchor, score, k))
                    }
                }
            }
        }
        let startup = b
            .iter()
            .any(|m| m.name == "openrc.changed" || m.name == "openrc.new");
        self.repeated
            .retain(|_, (last, _)| *last <= t && t - *last <= 90);
        for (k, m, score, resource) in candidates {
            if self.repeated.len() >= 640 && !self.repeated.contains_key(&k) {
                continue;
            }
            let counter = self.repeated.entry(k.clone()).or_default();
            if t.saturating_sub(counter.0)
                > if m.source == "disk" || m.source == "process" {
                    20
                } else {
                    8
                }
            {
                counter.1 = 0
            }
            counter.0 = t;
            counter.1 = counter.1.saturating_add(1);
            let hst = m.name.ends_with(".multivariate");
            let joint = !hst && multi.get(&resource).is_some_and(|v| *v >= threshold * 0.8);
            let need = if joint { repeats - 1 } else { repeats }
                + u32::from(startup || m.source == "process");
            if counter.1 >= need {
                let mut e = event(
                    "anomaly",
                    "warning",
                    "firing",
                    &k,
                    if joint {
                        (score * multi[&resource]).sqrt()
                    } else {
                        score
                    },
                );
                e.detector = if joint {
                    "hybrid"
                } else if hst {
                    "half_space_trees"
                } else {
                    "statistical"
                }
                .into();
                e.metric = Some(m);
                result.push(e)
            }
        }
        result.extend(drift);
        for e in &mut result {
            e.timestamp = t
        }
        b.extend(extra);
        result
    }
}
pub trait AnomalyDetector<Input = f64, Output = f64> {
    fn observe(&mut self, x: Input, t: u64, freeze: bool, warm: u64) -> Output;
}
impl<'a> AnomalyDetector<(&'a [Option<f64>], &'a Ml), Option<f64>> for ml::Forest {
    fn observe(
        &mut self,
        x: (&'a [Option<f64>], &'a Ml),
        t: u64,
        freeze: bool,
        warm: u64,
    ) -> Option<f64> {
        self.observe_vector(x.0, x.1, t, freeze, warm)
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Bin {
    avg: f64,
    days: u32,
    last_day: u64,
}
impl Profile {
    pub fn ready(&self, t: u64, warm: u64) -> bool {
        self.window.len() >= 12 && t.saturating_sub(self.first) >= warm
    }
    pub fn status(&self, t: u64, warm: u64) -> serde_json::Value {
        serde_json::json!({"ready":self.ready(t,warm),"short":self.window.len(),"medium":self.medium,"long":self.long,"seasonal_bins":self.bins.len(),"shift":self.shift,"last":self.last})
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    bins: Map<u8, Bin>,
    medium: f64,
    long: f64,
    shift: u32,
    learned: u64,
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
        let day = t / 86400;
        let slot = ((t / 3600) % 24 + 24 * u64::from((day + 3) % 7 >= 5)) as u8;
        let range = self.stddev.max(self.long.abs() * 0.03 + 0.1);
        if let Some(bin) = self.bins.get(&slot) {
            if bin.days >= 3 && (x - bin.avg).abs() < 2. * range {
                score *= 0.35
            }
        }
        if freeze {
            return score;
        }
        if self.learned == 0 || self.window.len() < 12 {
            self.medium = x;
            self.long = x
        }
        if score >= 0.8 {
            self.shift = self.shift.saturating_add(1)
        } else {
            self.shift = 0
        }
        if score < 0.8 || self.shift > 360 && self.shift.is_multiple_of(12) {
            let dt = t.saturating_sub(self.learned).clamp(1, 60) as f64;
            let x = if self.shift > 360 {
                self.mean + (x - self.mean).clamp(-range, range)
            } else {
                x
            };
            self.medium += dt / 3600. * (x - self.medium).clamp(-4. * range, 4. * range);
            self.long += dt / 604800. * (x - self.long).clamp(-6. * range, 6. * range);
            self.learned = t;
            let bin = self.bins.entry(slot).or_default();
            if bin.days == 0 {
                bin.avg = x
            }
            if bin.days == 0 || bin.last_day != day {
                bin.days = bin.days.saturating_add(1);
                bin.last_day = day
            }
            bin.avg += 0.02 * (x - bin.avg).clamp(-3. * range, 3. * range);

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
