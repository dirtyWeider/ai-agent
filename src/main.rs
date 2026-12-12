use ai_monitor_agent::{analysis::*, transport::*, *};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::*,
};
mod cli;
fn restore(path: &Path, write: bool) -> Result<State> {
    if !path.exists() {
        return Ok(State::default());
    }
    ensure!(path.metadata()?.len() < 400 * 1048576);
    let raw = fs::read(path)?;
    match serde_json::from_slice::<State>(&raw) {
        Ok(s) => {
            if write && s.version == 0 {
                atomic(&path.with_extension("v01"), &raw)?;
            }
            Ok(s)
        }
        Err(e) if write => {
            eprintln!("corrupt checkpoint: {e}");
            fs::rename(path, path.with_extension("corrupt"))?;
            Ok(State::default())
        }
        Err(e) => Err(e.into()),
    }
}
fn save(s: &mut State, path: &Path, limit: u64) -> Result<()> {
    s.version = 2;
    loop {
        let bytes = serde_json::to_vec(s)?;
        if bytes.len() as u64 <= limit {
            return atomic(path, &bytes);
        }
        eprintln!("model quota reached, reducing checkpoint");
        if !s.engine.models.is_empty() {
            let keep = s.engine.models.len() / 2;
            while s.engine.models.len() > keep {
                s.engine.models.pop_last();
            }
        } else if s.engine.forests.pop_last().is_none() {
            bail!("checkpoint exceeds configured quota")
        }
    }
}

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed)
}
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct State {
    version: u8,
    correlation: correlation::Correlator,
    trends: forecast::Trends,
    engine: Engine,
    logs: logs::Logs,
    lost: u64,
    sent: u64,
}
fn print(x: impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string(&x)?);
    Ok(())
}
fn load_rules(p: &Path) -> Result<Rules> {
    ensure!(p.metadata()?.len() < 262144);
    Rules::parse(&fs::read_to_string(p)?)
}
fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    let mut args: Vec<_> = env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    args.retain(|a| a != "--json");
    if args.is_empty() || args[0] == "--help" {
        println!("{}", cli::HELP);
        return Ok(());
    }
    let cmd = args.join(" ");
    if cmd == "version" {
        println!("ai-monitor-agent {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let path =
        PathBuf::from(env::var("AI_MONITOR_CONFIG").unwrap_or("/etc/ai-monitor/agent.toml".into()));
    let rp = path.with_file_name("rules.toml");
    let c = Config::load(&path)?;
    let dir = Path::new(&c.storage.directory);
    let mut linux = linux::Linux::default();
    match cmd.as_str() {
        "config validate" => {
            println!("OK");
            return Ok(());
        }
        "rules validate" => {
            load_rules(&rp)?;
            println!("OK");
            return Ok(());
        }
        "detect" | "metrics" | "metrics --json" => {
            let mut b = linux.collect(&c, 0);
            logs::Logs::default().poll(&c, &mut b);
            if cmd == "detect" {
                b.retain(|m| m.source == "system" || m.name == "agent.unavailable")
            }
            return cli::show(b, json);
        }
        "plugin list" => {
            for m in plugins::discover(&c.plugins.directory) {
                println!("{} enabled={}", m.plugin.name, m.plugin.enabled)
            }
            return Ok(());
        }
        _ if args.len() == 3 && args[0] == "plugin" => {
            ensure!(args[2]
                .chars()
                .all(|x| x.is_ascii_alphanumeric() || x == '-'));
            let p = Path::new(&c.plugins.directory).join(format!("{}.toml", args[2]));
            return match args[1].as_str() {
                "test" => print(plugins::load(&p)?.run()?),
                "enable" | "disable" => plugins::toggle(&p, args[1] == "enable"),
                _ => bail!("unknown plugin command"),
            };
        }
        "doctor" => {
            let mut b = linux.collect(&c, 0);
            logs::Logs::default().poll(&c, &mut b);
            let id = fs::read_to_string(dir.join("id")).ok();
            let core = if !c.core.enabled {
                "disabled"
            } else if id.as_ref().is_some_and(|id| {
                Client::new(&c.core)
                    .and_then(|x| x.send("heartbeat", &packet(id, json!({}))?))
                    .is_ok()
            }) {
                "ok"
            } else {
                "unavailable"
            };
            let device = fs::File::options()
                .read(true)
                .write(true)
                .open("/dev/null")
                .is_ok();
            return cli::show(
                json!({"config":"ok","rules":load_rules(&rp).is_ok(),"storage":dir,"owner":dir.metadata().ok().map(|m|m.uid()),"uid":unsafe{libc::geteuid()},"dev_null":device,"core":core,"metrics":b.len(),"checks":b.iter().filter(|m|m.source=="agent").collect::<Vec<_>>(),"sources":(["/proc/stat","/proc/meminfo","/proc/diskstats","/proc/net/dev","/dev/kmsg","/var/log/messages"].map(|p|(p,fs::File::open(p).is_ok()))),"state_valid":restore(&dir.join("state.json"),false).is_ok(),"service_status":fs::read(dir.join("status.json")).ok().and_then(|v|serde_json::from_slice::<serde_json::Value>(&v).ok())}),
                json,
            );
        }
        "run" | "anomaly reset" | "learning pause" | "learning resume" => (),
        _ if matches!(
            args[0].as_str(),
            "events"
                | "incidents"
                | "incident"
                | "anomaly"
                | "learning"
                | "health"
                | "status"
                | "forecast"
                | "top"
        ) =>
        {
            return cli::query(&c, &args, json)
        }
        _ => bail!("unknown command, see --help"),
    }
    if cmd == "run" {
        fs::create_dir_all(dir)?
    }
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() },
        "storage requires private directory owned by current user"
    );
    let pause = dir.join("paused");
    if cmd == "learning pause" {
        return atomic(&pause, b"paused");
    }
    if cmd == "learning resume" {
        if pause.exists() {
            fs::remove_file(pause)?
        }
        return Ok(());
    }
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))?;
    lock.try_lock()
        .map_err(|_| anyhow::anyhow!("stop the agent first"))?;
    let state = dir.join("state.json");
    let mut s = restore(&state, true)?;
    let quota = c.storage.max_models_mb * 1048576;
    let ttl = c.storage.retention_days * 86400;
    if cmd == "anomaly reset" {
        s.engine.reset();
        return save(&mut s, &state, quota);
    }
    let id_path = dir.join("id");
    if !id_path.exists() {
        atomic(&id_path, uuid().as_bytes())?
    }
    let id = fs::read_to_string(id_path)?;
    let ep = dir.join(history::EVENTS);
    let ip = dir.join(history::INCIDENTS);
    if s.version == 0 && !ep.exists() {
        if let Ok(bytes) = fs::read(dir.join("events.json")) {
            if let Ok(old) = serde_json::from_slice::<Vec<Event>>(&bytes) {
                history::append(&ep, &old, c.storage.max_events_mb * 1048576, ttl, true)?
            }
        }
    }
    unsafe {
        for sig in [libc::SIGINT, libc::SIGTERM] {
            libc::signal(sig, stop as *const () as libc::sighandler_t);
        }
    }
    let mut queue = Queue::open(dir.join("queue"), c.storage.max_buffer_mb * 1048576)?;
    queue.lost += s.lost;
    queue.sent = s.sent;
    let q = Arc::new(Mutex::new(queue));
    let worker = if c.core.enabled {
        Some(start(c.core.clone(), id.clone(), q.clone())?)
    } else {
        None
    };
    let mut rules = if c.analysis.rules {
        load_rules(&rp)?
    } else {
        Rules::default()
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    let mut busy = false;
    let mut overloaded = false;
    let mut due = std::collections::BTreeMap::new();
    let mut unavailable = std::collections::BTreeMap::new();
    let mut report = 0;
    let mut checkpoint = 0;
    let begin = Instant::now();
    let mut latest = std::collections::BTreeMap::new();
    loop {
        let tick = Instant::now();
        let elapsed = begin.elapsed().as_secs();
        let mut sampling = c.clone();
        if overloaded {
            sampling.collectors.insert("processes".into(), false);
        }
        let mut b = linux.collect(&sampling, elapsed);
        s.logs.poll(&c, &mut b);
        if c.analysis.rules {
            match load_rules(&rp) {
                Ok(r) => rules = r,
                Err(_) => eprintln!("rules invalid, keeping previous version"),
            }
        }
        due.retain(|_, when| *when > elapsed);
        let base = rules.rule.len();
        if c.plugins.enabled {
            for mut m in plugins::discover(&c.plugins.directory)
                .into_iter()
                .filter(|m| m.plugin.enabled)
            {
                if c.analysis.rules {
                    rules.rule.extend(m.rules())
                }
                if due.len() < 128
                    && !overloaded
                    && !busy
                    && elapsed >= *due.get(&m.plugin.name).unwrap_or(&0)
                {
                    due.insert(
                        m.plugin.name.clone(),
                        elapsed + seconds(&m.plugin.interval)?,
                    );
                    busy = true;
                    let tx = tx.clone();
                    thread::spawn(move || {
                        let _ = tx.send(m.run());
                    });
                }
            }
        }
        if let Ok(r) = rx.try_recv() {
            busy = false;
            match r {
                Ok(data) => b.extend(data),
                Err(_) => linux.errors += 1,
            }
        }
        let t = now();
        s.engine.paused = pause.exists();
        let events = s.engine.run(&rules, &mut b, &c.analysis, t);
        let critical = events.iter().any(|e| e.severity == "critical");
        history::append(
            &ep,
            &events,
            c.storage.max_events_mb * 1048576,
            ttl,
            critical,
        )?;
        s.engine.refresh(&mut s.correlation, t);
        let incidents = s.correlation.step(&events, &b, &c.analysis, t);
        history::append(
            &ip,
            &incidents,
            c.storage.max_incidents_mb * 524288,
            ttl,
            critical,
        )?;
        if !incidents.is_empty() || elapsed == 0 {
            let snap = serde_json::to_vec(&s.correlation.active)?;
            if snap.len() as u64 <= c.storage.max_incidents_mb * 524288 {
                atomic(&dir.join("incidents/active.json"), &snap)?
            } else {
                eprintln!("active incident quota exceeded")
            }
        }
        if c.analysis.forecast.enabled
            && (elapsed == 0
                || b.iter()
                    .any(|m| m.name == "disk.usage" || m.name == "process.rss")
                || elapsed >= checkpoint)
        {
            let forecast = s.trends.update(&b, t);
            atomic(&dir.join("forecast.json"), &serde_json::to_vec(&forecast)?)?
        }
        if !incidents.is_empty() {
            print(&incidents)?
        }
        rules.rule.truncate(base);
        if !events.is_empty() {
            if !c.analysis.correlation.enabled || critical {
                print(&events)?;
            }
            atomic(&dir.join("events.json"), &serde_json::to_vec(&events)?)?
        }
        let mut queue = q.lock().unwrap();
        for (name, v) in [
            ("queue_bytes", queue.bytes),
            ("queue_batches", queue.count() as u64),
            ("sent", queue.sent),
            ("lost", queue.lost),
            ("connected", u64::from(queue.connected)),
            ("profiles", s.engine.models.len() as u64),
            (
                "storage_bytes",
                queue.bytes + state.metadata().map_or(0, |m| m.len()),
            ),
        ] {
            b.push(Metric::new(&format!("agent.{name}"), v as f64, "count"))
        }
        if let Some(w) = &worker {
            for priority in [0, 1] {
                let items: Vec<_> = events
                    .iter()
                    .filter(|x| u8::from(x.severity != "critical") == priority)
                    .collect();
                if !items.is_empty() {
                    queue.put(priority, items.len(), &packet(&id, &items)?)?;
                    w.unpark()
                }
            }
            if !incidents.is_empty() {
                let mut packet: serde_json::Value =
                    serde_json::from_slice(&packet(&id, json!([]))?)?;
                packet["incidents"] = json!(incidents);
                queue.put(
                    if critical { 0 } else { 1 },
                    0,
                    &serde_json::to_vec(&packet)?,
                )?;
                w.unpark()
            }
            for m in &b {
                if latest.len() < 16000 {
                    latest.insert(m.key(), m.clone());
                }
            }
            if elapsed >= report {
                let data: Vec<_> = latest.values().collect();
                for chunk in data.chunks(1000) {
                    queue.put(2, 0, &packet(&id, chunk)?)?
                }
                latest.clear();
                report = elapsed + c.core.report_interval;
                w.unpark()
            }
        }
        s.lost = queue.lost;
        s.sent = queue.sent;
        for m in &b {
            if m.name == "agent.collector" {
                unavailable.remove(&m.labels["collector"]);
            }
        }
        unavailable.remove("logs");
        for m in &b {
            if m.name == "agent.unavailable" {
                unavailable.insert(m.labels["collector"].clone(), m.timestamp);
            }
        }
        let status = json!({"version":2,"incidents":s.correlation.active.len(),"paused":s.engine.paused,"forests":s.engine.forests.len(),"name":c.agent.name,"id":id,"timestamp":now(),"metrics":b.len(),"profiles":s.engine.models.len(),"queue":queue.count(),"lost":s.lost,"connected":queue.connected,"core_enabled":c.core.enabled,"unavailable":unavailable});
        drop(queue);
        atomic(&dir.join("status.json"), &serde_json::to_vec(&status)?)?;
        if elapsed >= checkpoint || critical {
            save(&mut s, &state, quota)?;
            checkpoint = elapsed + 30
        }
        overloaded = tick.elapsed() > Duration::from_secs(3);
        while tick.elapsed() < Duration::from_secs(5) {
            if STOP.load(Ordering::Relaxed) {
                return save(&mut s, &state, quota);
            }
            thread::sleep(Duration::from_millis(100))
        }
    }
}
