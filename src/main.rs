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
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed)
}
#[derive(Serialize, Deserialize, Default)]
struct State {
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
    let args: Vec<_> = env::args().skip(1).collect();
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
            return print(b);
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
        "status" => {
            let mut status: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("status.json"))?)?;
            status["stale"] =
                json!(now().saturating_sub(status["timestamp"].as_u64().unwrap_or_default()) > 15);
            return print(status);
        }
        "run" | "anomaly reset" | "anomaly status" | "doctor" => (),
        _ => bail!("unknown command, see README.md"),
    }
    fs::create_dir_all(dir)?;
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() },
        "storage requires private directory owned by current user"
    );
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))?;
    let exclusive = matches!(cmd.as_str(), "run" | "anomaly reset");
    if exclusive {
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("stop the agent first"))?
    }
    let id_path = dir.join("id");
    if !id_path.exists() {
        lock.try_lock()
            .or_else(|e| if exclusive { Ok(()) } else { Err(e) })?;
        if !id_path.exists() {
            atomic(&id_path, uuid().as_bytes())?
        }
    }
    let id = fs::read_to_string(id_path)?;
    let state = dir.join("state.json");
    let mut s: State = if state.exists() {
        serde_json::from_slice(&fs::read(&state)?)?
    } else {
        State::default()
    };
    if cmd == "anomaly status" {
        return print(json!({"profiles":s.engine.models.len()}));
    }
    if cmd == "anomaly reset" {
        s.engine.models.clear();
        return atomic(&state, &serde_json::to_vec(&s)?);
    }
    if cmd == "doctor" {
        let mut b = linux.collect(&c, 0);
        s.logs.poll(&c, &mut b);
        let core = if !c.core.enabled {
            "disabled"
        } else if Client::new(&c.core)
            .and_then(|x| x.send("heartbeat", &packet(&id, json!({}))?))
            .is_ok()
        {
            "ok"
        } else {
            "unavailable"
        };
        return print(
            json!({"config":"ok","rules":load_rules(&rp).is_ok(),"storage":dir,"core":core,"metrics":b.len(),"checks":b.iter().filter(|m|m.source=="agent").collect::<Vec<_>>(),"sources":(["/proc/stat","/proc/meminfo","/proc/diskstats","/proc/net/dev","/dev/kmsg"].map(|p|(p,fs::File::open(p).is_ok())))}),
        );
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
        let base = rules.rule.len();
        if c.plugins.enabled {
            for mut m in plugins::discover(&c.plugins.directory)
                .into_iter()
                .filter(|m| m.plugin.enabled)
            {
                if c.analysis.rules {
                    rules.rule.extend(m.rules())
                }
                if !overloaded && !busy && elapsed >= *due.get(&m.plugin.name).unwrap_or(&0) {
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
        let events = s.engine.run(&rules, &mut b, &c.analysis, now());
        rules.rule.truncate(base);
        if !events.is_empty() {
            print(&events)?;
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
        let status = json!({"name":c.agent.name,"id":id,"timestamp":now(),"metrics":b.len(),"profiles":s.engine.models.len(),"queue":queue.count(),"lost":s.lost,"connected":queue.connected,"core_enabled":c.core.enabled,"unavailable":unavailable});
        drop(queue);
        atomic(&dir.join("status.json"), &serde_json::to_vec(&status)?)?;
        if elapsed >= checkpoint || !events.is_empty() {
            atomic(&state, &serde_json::to_vec(&s)?)?;
            checkpoint = elapsed + 30
        }
        overloaded = tick.elapsed() > Duration::from_secs(3);
        while tick.elapsed() < Duration::from_secs(5) {
            if STOP.load(Ordering::Relaxed) {
                return atomic(&state, &serde_json::to_vec(&s)?);
            }
            thread::sleep(Duration::from_millis(100))
        }
    }
}
