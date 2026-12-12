use super::*;
use analysis::{seconds, Rules};
use std::{
    io::Read,
    os::unix::{fs::MetadataExt, io::AsRawFd, process::CommandExt},
    process::{Command, Stdio},
    thread,
};
#[derive(Deserialize)]
pub struct Manifest {
    pub plugin: Info,
    collector: Collector,
    metrics: Map<String, String>,
    #[serde(default)]
    rule: Vec<analysis::Rule>,
}
#[derive(Deserialize)]
pub struct Info {
    pub name: String,
    pub enabled: bool,
    pub interval: String,
    timeout: String,
    version: String,
}
#[derive(Deserialize)]
struct Collector {
    command: String,
    args: Vec<String>,
    format: String,
}
pub fn trusted(p: &Path) -> Result<()> {
    ensure!(
        p.is_absolute() && p.canonicalize()? == p,
        "use canonical absolute path"
    );
    for part in p.ancestors() {
        let m = part.symlink_metadata()?;
        ensure!(
            (part.parent().is_none() || m.uid() == 0 || m.uid() == unsafe { libc::geteuid() })
                && m.mode() & 0o022 == 0
                && !m.is_symlink(),
            "unsafe ownership or permissions"
        )
    }
    ensure!(p.is_file());
    Ok(())
}
pub fn load(p: &Path) -> Result<Manifest> {
    trusted(p)?;
    ensure!(p.metadata()?.len() < 65536);
    let s = fs::read_to_string(p)?;
    let mut m: Manifest = toml::from_str(&s)?;
    let info = &m.plugin;
    ensure!(
        p.file_stem().and_then(|x| x.to_str()) == Some(&info.name)
            && info
                .name
                .chars()
                .all(|x| x.is_ascii_alphanumeric() || x == '-')
            && !info.version.is_empty()
            && m.collector.format == "json"
            && seconds(&info.interval)? > 0
            && (1..=60).contains(&seconds(&info.timeout)?)
    );
    trusted(Path::new(&m.collector.command))?;
    if !m.rule.is_empty() {
        let mut v: toml::Value = toml::from_str(&s)?;
        let mut table = toml::Table::new();
        table.insert(
            "rule".into(),
            v.as_table_mut().unwrap().remove("rule").unwrap(),
        );
        m.rule = Rules::parse(&toml::to_string(&table)?)?.rule
    }
    Ok(m)
}
pub fn discover(dir: &str) -> Vec<Manifest> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|x| x.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .take(32)
        .filter_map(|p| match load(&p) {
            Ok(m) => Some(m),
            Err(_) => {
                eprintln!("plugin unavailable");
                None
            }
        })
        .collect()
}
pub fn toggle(p: &Path, on: bool) -> Result<()> {
    load(p)?;
    let mut v: toml::Value = toml::from_str(&fs::read_to_string(p)?)?;
    v["plugin"]["enabled"] = on.into();
    let mode = p.metadata()?.permissions();
    atomic(p, toml::to_string(&v)?.as_bytes())?;
    fs::set_permissions(p, mode)?;
    Ok(())
}
fn drain(pipe: &mut (impl Read + AsRawFd), buf: &mut Vec<u8>) -> Result<()> {
    ensure!(unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == 0);
    let mut chunk = [0; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                ensure!(buf.len() + n <= 65536, "plugin output limit");
                buf.extend(&chunk[..n])
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
impl Manifest {
    pub fn rules(&mut self) -> Vec<analysis::Rule> {
        std::mem::take(&mut self.rule)
    }
    pub fn run(&self) -> Result<Vec<Metric>> {
        let c = &self.collector;
        trusted(Path::new(&c.command))?;
        let limit = Duration::from_secs(seconds(&self.plugin.timeout)?);
        let mut child = Command::new(&c.command)
            .args(&c.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let start = Instant::now();
        let mut out = vec![];
        let mut err = vec![];
        let result = (|| -> Result<()> {
            loop {
                let status = child.try_wait()?;
                drain(child.stdout.as_mut().unwrap(), &mut out)?;
                drain(child.stderr.as_mut().unwrap(), &mut err)?;
                if let Some(s) = status {
                    ensure!(s.success(), "plugin failed");
                    return Ok(());
                }
                ensure!(start.elapsed() < limit, "plugin timeout");
                thread::sleep(Duration::from_millis(20))
            }
        })();
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        child.wait()?;
        result?;
        let mut data: Vec<Metric> =
            serde_json::from_slice(&out).map_err(|_| anyhow::anyhow!("invalid plugin JSON"))?;
        ensure!(data.len() <= 128);
        for m in &mut data {
            ensure!(
                m.name.starts_with(&format!("{}.", self.plugin.name))
                    && self.metrics.contains_key(&m.name)
                    && m.name.len() <= 128
                    && m.labels.len() <= 12
                    && m.labels.iter().all(|(k, v)| k.len() < 64 && v.len() < 256)
                    && m.value.is_finite()
                    && m.value.abs() < 1e100
                    && matches!(m.kind.as_str(), "gauge" | "boolean" | "counter")
            );
            m.source = self.plugin.name.clone();
            m.description = self.metrics[&m.name].chars().take(256).collect();
            m.timestamp = now()
        }
        Ok(data)
    }
}
