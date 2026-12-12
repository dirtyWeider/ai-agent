use super::*;
use std::{
    hash::{Hash, Hasher},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
};
#[derive(Default, Serialize, Deserialize)]
pub struct Logs {
    offsets: Map<String, (u64, u64, u64)>,
    known: Map<String, u64>,
}
fn classify(line: &str) -> Option<&'static str> {
    if line.contains("sshd") || line.contains("dropbear") {
        if [
            "failed ",
            "bad password",
            "invalid user",
            "nonexistent user",
            "non-existent",
            "login attempt for nonexistent",
        ]
        .iter()
        .any(|x| line.contains(x))
        {
            return Some("ssh.failed_login");
        }
        if line.contains("accepted ") || line.contains("auth succeeded") {
            return Some("ssh.login");
        }
    }
    for (k, n) in [
        ("out of memory", "kernel.oom_kill"),
        ("oom-kill", "kernel.oom_kill"),
        ("killed process", "kernel.oom_kill"),
        ("oops:", "kernel.oops"),
        ("kernel panic", "kernel.panic"),
        ("segfault", "kernel.segfault"),
        ("i/o error", "kernel.io_error"),
        ("fs error", "kernel.fs_error"),
        ("blocked for more than", "kernel.hung"),
        ("soft lockup", "kernel.soft_lockup"),
        ("hard lockup", "kernel.hard_lockup"),
        ("netdev watchdog", "kernel.net_error"),
        ("watchdog", "kernel.watchdog"),
        ("sudo:", "auth.sudo"),
        (" su:", "auth.su"),
        ("doas", "auth.doas"),
        ("error", "syslog.error"),
        ("fail", "syslog.error"),
        ("kernel:", "kernel.message"),
    ] {
        if line.contains(k) {
            return Some(n);
        }
    }
    None
}
impl Logs {
    fn fresh(&mut self, k: String) -> bool {
        if self.known.contains_key(&k) {
            return false;
        }
        if self.known.len() >= 4096 {
            return false;
        }
        self.known.insert(k, now());
        true
    }
    pub fn poll(&mut self, c: &Config, b: &mut Vec<Metric>) {
        if !["syslog", "ssh", "kernel"].iter().any(|k| c.on(k)) {
            return;
        }
        let defaults = vec![
            "/var/log/messages".into(),
            "/var/log/auth.log".into(),
            "/var/log/secure".into(),
            "/var/log/syslog".into(),
        ];
        self.known
            .retain(|_, t| now().saturating_sub(*t) < 7 * 86400);
        let mut available = false;
        let mut groups = Map::new();
        let mut errors = 0;
        for path in c
            .logging
            .paths
            .as_ref()
            .unwrap_or(&defaults)
            .iter()
            .take(16)
        {
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Ok(mut f) = fs::File::open(path) else {
                continue;
            };
            available = true;
            let cursor = self.offsets.entry(path.clone()).or_insert((
                meta.dev(),
                meta.ino(),
                meta.len().saturating_sub(65536),
            ));
            if cursor.0 != meta.dev() || cursor.1 != meta.ino() || cursor.2 > meta.len() {
                *cursor = (meta.dev(), meta.ino(), 0)
            }
            if f.seek(SeekFrom::Start(cursor.2)).is_err() {
                continue;
            }
            let mut data = vec![];
            if f.take(65536).read_to_end(&mut data).is_err() {
                continue;
            }
            let mut consumed = 0;
            for raw in data.split_inclusive(|x| *x == 10) {
                if raw.last() != Some(&10) && raw.len() < 4096 {
                    break;
                }
                consumed += raw.len();
                let line =
                    String::from_utf8_lossy(&raw[..raw.len().min(4096)]).to_ascii_lowercase();
                let Some(name) = classify(&line) else {
                    continue;
                };
                if !c.on(if name.starts_with("auth.") {
                    "ssh"
                } else {
                    name.split('.').next().unwrap()
                }) {
                    continue;
                }
                let mut m = Metric::new(name, 1., "count");
                if name.starts_with("ssh.") {
                    let ip = line
                        .split_whitespace()
                        .filter_map(|x| {
                            let v = x.trim_matches([',', '[', ']']);
                            v.parse::<std::net::IpAddr>()
                                .ok()
                                .or_else(|| v.parse::<std::net::SocketAddr>().ok().map(|s| s.ip()))
                        })
                        .next();
                    if let Some(ip) = ip {
                        m = m.tag("source_ip", &ip.to_string());
                        if name == "ssh.login" && self.fresh(format!("ip:{ip}")) {
                            b.push(
                                Metric::new("ssh.new_ip", 1., "bool")
                                    .tag("source_ip", &ip.to_string()),
                            )
                        }
                    }
                    if line.contains("invalid user") || line.contains("nonexistent") {
                        {
                            let mut detail = Metric::new("ssh.invalid_user", 1., "bool");
                            detail.labels = m.labels.clone();
                            b.push(detail)
                        }
                    }
                    if name == "ssh.login" {
                        if line.contains(" root ") || line.contains("'root'") {
                            {
                                let mut detail = Metric::new("ssh.root", 1., "bool");
                                detail.labels = m.labels.clone();
                                b.push(detail)
                            }
                        }
                        if line
                            .split_whitespace()
                            .find_map(|x| {
                                let h = x.get(..2)?;
                                (x.len() == 8 && x.as_bytes()[2] == 58 && x.as_bytes()[5] == 58)
                                    .then(|| h.parse::<u8>().ok())
                                    .flatten()
                            })
                            .is_some_and(|h| h < 5)
                        {
                            {
                                let mut detail = Metric::new("ssh.off_hours", 1., "bool");
                                detail.labels = m.labels.clone();
                                b.push(detail)
                            }
                        }
                    }
                } else {
                    if !matches!(
                        name,
                        "kernel.message" | "auth.sudo" | "auth.su" | "auth.doas"
                    ) {
                        errors += 1;
                    }
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    for word in line
                        .split_whitespace()
                        .skip(3)
                        .filter(|w| w.chars().all(char::is_alphabetic))
                        .take(12)
                    {
                        word.hash(&mut h)
                    }
                    let id = h.finish().to_string();
                    if self.fresh(id.clone()) && b.len() < 18000 {
                        b.push(Metric::new("syslog.new_pattern", 1., "bool").tag("hash", &id))
                    }
                }
                let key = m.key();
                if let Some(old) = groups.get_mut(&key) {
                    let old: &mut Metric = old;
                    old.value += 1.
                } else if groups.len() < 512 || name.starts_with("kernel.") {
                    groups.insert(key, m);
                }
                if b.len() > 18000 {
                    b.truncate(18000)
                }
            }
            self.offsets.get_mut(path).unwrap().2 += consumed as u64;
        }
        if available {
            add_errors(b, errors);
            b.extend(groups.into_values())
        } else {
            b.push(Metric::new("agent.unavailable", 1., "bool").tag("collector", "logs"))
        }
    }
}
fn add_errors(b: &mut Vec<Metric>, n: u64) {
    b.push(Metric::new("syslog.errors", n as f64, "errors"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sources() {
        for (l, n) in [
            ("sshd: failed password", "ssh.failed_login"),
            ("dropbear: bad password attempt", "ssh.failed_login"),
            ("dropbear: pubkey auth succeeded", "ssh.login"),
            ("kernel: out of memory", "kernel.oom_kill"),
        ] {
            assert_eq!(classify(l), Some(n))
        }
    }
}
