use super::*;
use serde_json::json;
use std::{
    io::Read,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
};
pub struct Client {
    agent: ureq::Agent,
    base: String,
    token: String,
}
impl Client {
    pub fn new(c: &Core) -> Result<Self> {
        let p = Path::new(&c.token_file);
        plugins::trusted(p)?;
        ensure!(
            p.metadata()?.mode() & 0o007 == 0 && p.metadata()?.len() < 4096,
            "unsafe token"
        );
        let token = fs::read_to_string(p)?.trim().to_owned();
        ensure!(!token.is_empty() && token.bytes().all(|x| x.is_ascii_graphic()));
        let mut roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = &c.ca_der {
            roots.add(fs::read(path)?.into())?
        }
        #[allow(deprecated)] // Ring keeps the static MUSL build small.
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let agent = ureq::AgentBuilder::new()
            .https_only(true)
            .redirects(0)
            .timeout(Duration::from_secs(4))
            .tls_config(Arc::new(tls))
            .build();
        Ok(Self {
            agent,
            base: c.url.trim_end_matches('/').into(),
            token,
        })
    }
    pub fn send(&self, route: &str, data: &[u8]) -> Result<()> {
        let r = self
            .agent
            .post(&format!("{}/api/v1/agents/{route}", self.base))
            .set("Authorization", &format!("Bearer {}", self.token))
            .set("Content-Type", "application/json")
            .send_bytes(data)
            .map_err(|_| anyhow::anyhow!("Core unavailable"))?;
        ensure!(r.status() / 100 == 2);
        let v: serde_json::Value = serde_json::from_reader(r.into_reader().take(4096))?;
        ensure!(v["ack"] == true);
        Ok(())
    }
}
pub fn packet(id: &str, data: impl Serialize) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(
        &json!({"version":1,"agent_id":id,"timestamp":now(),"batch_id":uuid(),"data":data}),
    )?)
}
#[derive(Default)]
pub struct Queue {
    files: Map<String, u64>,
    pub bytes: u64,
    pub lost: u64,
    pub sent: u64,
    pub connected: bool,
    dir: PathBuf,
    limit: u64,
}
fn events(k: &str) -> u64 {
    k.split('-')
        .nth(2)
        .and_then(|v| v.parse().ok())
        .unwrap_or_default()
}
impl Queue {
    pub fn open(dir: PathBuf, limit: u64) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut q = Self {
            dir,
            limit,
            ..Self::default()
        };
        for e in fs::read_dir(&q.dir)? {
            let e = e?;
            let k = e.file_name().to_string_lossy().to_string();
            if k.ends_with(".json") && e.file_type()?.is_file() {
                let n = e.metadata()?.len();
                q.bytes += n;
                q.files.insert(k, n);
            }
        }
        q.trim()?;
        Ok(q)
    }
    fn trim(&mut self) -> Result<()> {
        while self.bytes > self.limit || self.files.len() > 2048 {
            let priority = self.files.last_key_value().unwrap().0.as_bytes()[0] as char;
            let k = self
                .files
                .range(priority.to_string()..)
                .next()
                .unwrap()
                .0
                .clone();
            self.remove(&k, false)?
        }
        Ok(())
    }
    fn remove(&mut self, k: &str, sent: bool) -> Result<()> {
        if let Some(n) = self.files.get(k) {
            fs::remove_file(self.dir.join(k))?;
            self.bytes -= n;
            self.files.remove(k);
            if sent {
                self.sent += events(k)
            } else {
                self.lost += events(k)
            }
        }
        Ok(())
    }
    pub fn put(&mut self, priority: u8, n: usize, data: &[u8]) -> Result<()> {
        let k = format!(
            "{priority}-{:020}-{n}-{}.json",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            uuid()
        );
        if data.len() as u64 > self.limit {
            self.lost += n as u64;
            return Ok(());
        }
        atomic(&self.dir.join(&k), data)?;
        self.bytes += data.len() as u64;
        self.files.insert(k, data.len() as u64);
        self.trim()
    }
    pub fn count(&self) -> usize {
        self.files.len()
    }
}
pub type Shared = Arc<Mutex<Queue>>;
pub fn start(c: Core, id: String, q: Shared) -> Result<thread::Thread> {
    let client = Client::new(&c)?;
    Ok(thread::spawn(move || {
        let mut registered = false;
        let mut next = Instant::now();
        let mut delay = 1;
        loop {
            let attempt = (|| -> Result<bool> {
                if !registered {
                    client.send(
                        "register",
                        &packet(&id, json!({"version":env!("CARGO_PKG_VERSION"),"capabilities":{"version":1,"metrics":1,"events":2,"incidents":1,"root_cause":1,"forecasts":1,"learning":1}}))?,
                    )?;
                    registered = true
                }
                if Instant::now() >= next {
                    client.send("heartbeat", &packet(&id, json!({}))?)?;
                    next = Instant::now() + Duration::from_secs(c.heartbeat_interval)
                }
                let item = {
                    let lock = q.lock().unwrap();
                    lock.files
                        .keys()
                        .next()
                        .map(|k| (k.clone(), lock.dir.join(k)))
                };
                if let Some((k, p)) = item {
                    client.send(
                        if k.starts_with('2') {
                            "metrics"
                        } else {
                            "events"
                        },
                        &fs::read(p)?,
                    )?;
                    q.lock().unwrap().remove(&k, true)?;
                    return Ok(true);
                }
                Ok(false)
            })();
            q.lock().unwrap().connected = attempt.is_ok();
            match attempt {
                Ok(more) => {
                    delay = 1;
                    if !more {
                        thread::park_timeout(Duration::from_millis(250))
                    }
                }
                Err(_) => {
                    registered = false;
                    let jitter = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .subsec_millis();
                    thread::sleep(Duration::from_millis(delay * 1000 + jitter as u64));
                    delay = (delay * 2).min(60)
                }
            }
        }
    })
    .thread()
    .clone())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded() -> Result<()> {
        let dir = std::env::temp_dir().join(uuid());
        let mut q = Queue::open(dir.clone(), 10)?;
        q.put(0, 1, b"critical")?;
        q.put(2, 0, b"metrics")?;
        q.put(1, 3, b"normal")?;
        assert_eq!(q.lost, 3);
        assert_eq!(Queue::open(dir.clone(), 10)?.bytes, 8);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
