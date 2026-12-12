use super::*;
use analysis::Event;
use root_cause::*;
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Incident {
    pub version: u8,
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub state: String,
    pub timestamp: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub anomaly_score: Option<f64>,
    pub confidence: f64,
    pub summary: String,
    pub root_cause: Cause,
    pub evidence: Vec<Metric>,
    pub alternatives: Vec<String>,
    pub recommendations: Vec<String>,
    pub missing: Vec<String>,
    pub related_events: Vec<String>,
    pub resource: String,
    pub family: String,
}
pub fn family(m: &Metric) -> &str {
    match m.name.as_str() {
        "kernel.oom_kill" => "memory",
        "kernel.io_error" | "cpu.iowait" => "disk",
        "agent.collector" => m.labels.get("collector").map_or("agent", String::as_str),
        _ => &m.source,
    }
}
pub fn resource(m: &Metric) -> String {
    let mut key = family(m).to_owned();
    for k in [
        "device",
        "mount",
        "interface",
        "source_ip",
        "service",
        "pid",
        "start_ticks",
        "id",
    ] {
        if let Some(v) = m.labels.get(k) {
            key.push_str(&format!("|{k}={v}"))
        }
    }
    key
}
#[derive(Default, Serialize, Deserialize)]
pub struct Correlator {
    pub active: Map<String, Incident>,
    cool: Map<String, u64>,
    context: Vec<Metric>,
}
fn record(i: &mut Incident, m: &Metric) {
    if let Some(old) = i.evidence.iter_mut().find(|x| x.name == m.name) {
        if m.name != "process.cpu" && m.name != "process.rss" || m.value > old.value {
            *old = m.clone()
        }
    } else if i.evidence.len() < 20 {
        i.evidence.push(m.clone())
    }
}
impl Correlator {
    pub fn step(&mut self, events: &[Event], b: &[Metric], a: &Analysis, t: u64) -> Vec<Incident> {
        let c = &a.correlation;
        let mut out = vec![];
        if !c.enabled {
            self.active.clear();
            return out;
        }
        self.cool
            .retain(|_, until| *until > t && *until <= t + c.cooldown_seconds);
        self.context
            .retain(|m| m.timestamp <= t && t - m.timestamp <= c.window_seconds);
        for m in b
            .iter()
            .filter(|m| {
                matches!(m.source.as_str(), "ssh" | "openrc")
                    || matches!(
                        m.name.as_str(),
                        "process.removed"
                            | "port.removed"
                            | "process.cpu"
                            | "process.rss"
                            | "syslog.errors"
                    )
            })
            .take(128)
        {
            if self.context.len() >= 256 {
                self.context.remove(0);
            }
            self.context.push(m.clone())
        }
        self.active.retain(|k, i| {
            if t < i.last_seen || t - i.last_seen > c.window_seconds {
                {
                    i.timestamp = t;
                    i.state = "resolved".into();
                    out.push(i.clone());
                    if self.cool.len() < 512 {
                        self.cool.insert(k.clone(), t + c.cooldown_seconds);
                    }
                }
                false
            } else {
                true
            }
        });
        let mut touched = std::collections::BTreeSet::new();
        for e in events.iter().filter(|e| e.state != "resolved") {
            let Some(m) = &e.metric else { continue };
            let key = resource(m);
            let f = family(m);
            if !self.active.contains_key(&key) {
                if m.name == "agent.collector"
                    || e.severity != "critical"
                        && (self.cool.contains_key(&key)
                            || self.active.len() >= c.max_active_incidents)
                {
                    continue;
                }
                if self.active.len() >= c.max_active_incidents {
                    if let Some(old) = self
                        .active
                        .iter()
                        .min_by_key(|(_, x)| (x.severity == "critical", x.last_seen))
                        .map(|(k, _)| k.clone())
                    {
                        self.active.remove(&old);
                    }
                }
                let kind = match f {
                    "cpu" => "cpu_load_anomaly",
                    "memory" => "memory_pressure",
                    "disk" => "disk_anomaly",
                    "network" => "network_anomaly",
                    "ssh" => "ssh_auth_activity",
                    "openrc" => "service_change",
                    _ => "resource_anomaly",
                };
                self.active.insert(
                    key.clone(),
                    Incident {
                        version: 1,
                        id: uuid(),
                        kind: kind.into(),
                        resource: key.clone(),
                        family: f.into(),
                        summary: format!("Отклонение ресурса {key}"),
                        severity: e.severity.clone(),
                        first_seen: t,
                        last_seen: t,
                        timestamp: t,
                        state: "pending".into(),
                        ..Default::default()
                    },
                );
            }
            let i = self.active.get_mut(&key).unwrap();
            if i.related_events.contains(&e.id) {
                continue;
            }
            if i.related_events.len() == 64 {
                i.related_events.remove(0);
            }
            i.related_events.push(e.id.clone());
            i.last_seen = t;
            if e.severity == "critical" || i.severity == "info" {
                i.severity = e.severity.clone()
            }
            if matches!(
                e.detector.as_str(),
                "statistical" | "half_space_trees" | "hybrid"
            ) {
                i.anomaly_score = Some(i.anomaly_score.unwrap_or_default().max(e.value))
            }
            record(i, m);
            touched.insert(key);
        }
        for (key, i) in &mut self.active {
            let f = i.family.clone();
            let deps = edges(&f).0;
            let mut changed = touched.contains(key);
            if changed {
                if let Some(m) = b
                    .iter()
                    .find(|m| m.name == "agent.collector" && m.labels.get("collector") == Some(&f))
                {
                    record(i, m)
                }
            }
            for m in self
                .context
                .iter()
                .chain(b)
                .filter(|m| deps.contains(&m.name.as_str()) && !m.labels.contains_key("core"))
            {
                let other = resource(m);
                if family(m) == f && other != *key && other != f && m.name != "openrc.running" {
                    continue;
                }
                if f == "ssh"
                    && (other != *key || m.name == "ssh.login" && m.timestamp < i.first_seen)
                {
                    continue;
                }
                if f == "openrc"
                    && m.name == "openrc.running"
                    && !key.ends_with(&format!(
                        "id={}",
                        m.labels.get("service").cloned().unwrap_or_default()
                    ))
                {
                    continue;
                }
                if m.name == "ssh.login"
                    && m.timestamp >= i.first_seen
                    && !i.evidence.iter().any(|x| x.name == m.name)
                {
                    changed = true
                }
                if changed {
                    record(i, m)
                }
            }
            if !changed {
                continue;
            }
            if i.state != "pending"
                && t.saturating_sub(i.timestamp) < c.window_seconds / 2
                && !events
                    .iter()
                    .any(|e| e.severity == "critical" && i.related_events.contains(&e.id))
                && f != "ssh"
            {
                continue;
            }
            i.timestamp = t;
            i.state = if i.state != "pending" {
                "updated"
            } else if i.severity == "critical"
                || i.related_events.len() > 1
                || t > i.first_seen
                || i.anomaly_score.is_none()
            {
                "firing"
            } else {
                "pending"
            }
            .into();
            if a.root_cause.enabled {
                infer(i, &f)
            }
            out.push(i.clone())
        }
        out
    }
}
