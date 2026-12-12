use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap as Map, fs, path::Path, time::*};
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn uuid() -> String {
    fs::read_to_string("/proc/sys/kernel/random/uuid")
        .expect("Linux UUID")
        .trim()
        .into()
}
pub fn atomic(p: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = p.with_extension("tmp");
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::File::options()
        .write(true)
        .truncate(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(tmp, p)?;
    fs::File::open(p.parent().unwrap())?.sync_all()?;
    Ok(())
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Metric {
    pub name: String,
    pub value: f64,
    pub unit: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default = "now")]
    pub timestamp: u64,
    #[serde(default)]
    pub labels: Map<String, String>,
    pub source: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub analyze: bool,
}
fn yes() -> bool {
    true
}
impl Metric {
    pub fn new(n: &str, v: f64, u: &str) -> Self {
        Self {
            name: n.into(),
            value: v,
            unit: u.into(),
            kind: match u {
                "bool" => "boolean",
                "counter" => "counter",
                _ => "gauge",
            }
            .into(),
            timestamp: now(),
            labels: Map::new(),
            source: n.split('.').next().unwrap().into(),
            description: String::new(),
            analyze: matches!(u, "percent" | "B/s" | "errors" | "ms" | "MiB"),
        }
    }
    pub fn tag(mut self, k: &str, v: &str) -> Self {
        self.labels.insert(k.into(), v.chars().take(256).collect());
        self
    }
    pub fn key(&self) -> String {
        format!("{}:{}:{:?}", self.source, self.name, self.labels)
    }
}
macro_rules! config {($n:ident{$($f:ident:$t:ty),*})=>{
#[derive(Deserialize,Clone)]#[serde(deny_unknown_fields)]pub struct $n{$(pub $f:$t),*}
}}
config!(Config{agent:Agent,core:Core,collectors:Map<String,bool>,analysis:Analysis,plugins:Plugins,storage:Storage,logging:Logging,security:Security});
config!(Agent {
    name: String,
    profile: String
});
config!(Core{enabled:bool,url:String,token_file:String,heartbeat_interval:u64,report_interval:u64,ca_der:Option<String>});
config!(Analysis {
    rules: bool,
    statistics: bool,
    machine_learning: bool,
    learning_period_days: u64
});
config!(Plugins {
    enabled: bool,
    directory: String
});
config!(Storage {
    directory: String,
    max_buffer_mb: u64
});
config!(Logging{level:String,paths:Option<Vec<String>>});
config!(Security { mode: String });
impl Config {
    pub fn load(p: &Path) -> Result<Self> {
        ensure!(p.metadata()?.len() < 262144);
        let c: Self = toml::from_str(&fs::read_to_string(p)?)?;
        ensure!(
            c.security.mode == "observe"
                && !c.agent.name.is_empty()
                && !c.agent.profile.is_empty()
                && matches!(c.logging.level.as_str(), "info" | "error" | "warning")
                && c.collectors.keys().all(|k| matches!(
                    k.as_str(),
                    "system"
                        | "cpu"
                        | "memory"
                        | "disk"
                        | "network"
                        | "processes"
                        | "openrc"
                        | "kernel"
                        | "ssh"
                        | "syslog"
                ))
                && c.core.report_interval <= 86400
                && c.core.heartbeat_interval <= 86400
                && (1..=1024).contains(&c.storage.max_buffer_mb)
                && c.core.heartbeat_interval > 0
                && c.core.report_interval > 0
                && c.analysis.learning_period_days <= 365
                && Path::new(&c.storage.directory).is_absolute()
                && (!c.core.enabled || c.core.url.starts_with("https://")),
            "invalid configuration"
        );
        Ok(c)
    }
    pub fn on(&self, k: &str) -> bool {
        self.collectors.get(k) == Some(&true)
    }
}
pub mod analysis;
pub mod linux;
pub mod logs;
pub mod plugins;
pub mod transport;
