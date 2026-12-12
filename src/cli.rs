use super::*;
use history::*;
use serde_json::Value;
pub const HELP: &str = "ai-monitor-agent  •  Linux observation
run | version | --help | status | metrics | detect | health | doctor | top
events [--follow] [--severity LEVEL] [--last N]
incidents [--active] [--follow] [--last N] | incident show ID
anomaly status | anomaly models | anomaly explain ID | anomaly reset
learning status | learning pause | learning resume | forecast
config validate | rules validate | plugin list | plugin test|enable|disable NAME
Add --json for machine-readable output. AI_MONITOR_CONFIG selects the TOML file.";
pub fn show(v: impl Serialize, json: bool) -> Result<()> {
    if json {
        return print(v);
    }
    let value = serde_json::to_value(v)?;
    if let Value::Array(rows) = &value {
        for row in rows {
            if row.get("id").is_some() {
                println!(
                    "{}  {}  {}  {}  {}  {}",
                    row["timestamp"],
                    row["severity"],
                    row["state"],
                    row.get("rule").unwrap_or(&row["type"]),
                    row["id"],
                    row.get("group").unwrap_or(&row["resource"])
                )
            } else {
                println!("{}", serde_json::to_string_pretty(row)?)
            }
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&value)?)
    }
    Ok(())
}
fn file(p: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}
pub fn query(c: &Config, args: &[String], json: bool) -> Result<()> {
    let dir = Path::new(&c.storage.directory);
    let command = args.join(" ");
    match command.as_str() {
        "top" => {
            let mut l = linux::Linux::default();
            let start = Instant::now();
            let mut latest = std::collections::BTreeMap::new();
            loop {
                for m in l
                    .collect(c, start.elapsed().as_secs())
                    .into_iter()
                    .filter(|m| {
                        matches!(
                            m.name.as_str(),
                            "cpu.usage"
                                | "memory.usage"
                                | "disk.usage"
                                | "process.cpu_top"
                                | "process.rss_top"
                                | "agent.rss"
                        ) && !m.labels.contains_key("core")
                    })
                {
                    let k = format!(
                        "{} {} {}",
                        m.name,
                        m.labels.get("rank").cloned().unwrap_or_default(),
                        m.labels.get("mount").cloned().unwrap_or_default()
                    );
                    latest.insert(k, m);
                }
                latest.retain(|_, m| now().saturating_sub(m.timestamp) < 20);
                if json {
                    print(latest.values().collect::<Vec<_>>())?
                } else {
                    println!("\x1b[2J\x1b[H AI Monitor  •  {}  •  Ctrl+C", c.agent.name);
                    for (k, m) in &latest {
                        println!(
                            "{k:32} {:10.2} {:8} {:?}",
                            m.value,
                            m.unit,
                            m.labels.get("name")
                        )
                    }
                }
                thread::sleep(Duration::from_secs(5))
            }
        }
        "health" | "status" => {
            let mut v = file(&dir.join("status.json"))?;
            let age = now().abs_diff(v["timestamp"].as_u64().unwrap_or_default());
            v["stale"] = json!(age > 15);
            return show(v, json);
        }
        "forecast" => return show(file(&dir.join("forecast.json"))?, json),
        "anomaly status" | "learning status" | "anomaly models" => {
            let s = restore(&dir.join("state.json"), false)?;
            let mut models = std::collections::BTreeMap::new();
            let warm = c.analysis.learning_period_days * 86400;
            for (k, p) in &s.engine.models {
                models.insert(k.clone(), p.status(now(), warm));
            }
            for (k, p) in &s.engine.forests {
                models.insert(format!("hst:{k}"),json!({"ready":p.ready()&&now().saturating_sub(p.first)>=warm,"samples":p.samples,"score":p.score,"last":p.last}));
            }
            let ready = models.values().filter(|v| v["ready"] == true).count();
            return show(
                if command == "anomaly models" {
                    json!(models)
                } else {
                    json!({"version":1,"paused":dir.join("paused").exists(),"algorithm":c.analysis.ml.algorithm,"profiles":models.len(),"ready":ready,"warmup_days":c.analysis.learning_period_days})
                },
                json,
            );
        }
        _ => (),
    }
    ensure!(
        !matches!(
            args.first().map(String::as_str),
            Some("learning" | "health" | "status" | "forecast" | "top")
        ),
        "invalid command"
    );
    let first = args.first().map_or("", String::as_str);
    let events = matches!(first, "events" | "anomaly");
    let path = dir.join(if events { EVENTS } else { INCIDENTS });
    let ttl = c.storage.retention_days * 86400;
    if first == "incident" || first == "anomaly" {
        ensure!(args.len() == 3 && args[1] == if events { "explain" } else { "show" });
        let mut found = None;
        read(&path, ttl, |v| {
            if v["id"] == args[2] {
                found = Some(v)
            }
        });
        if events && found.is_some() {
            let mut incident = None;
            read(&dir.join(INCIDENTS), ttl, |v| {
                if v["related_events"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| *id == args[2]))
                {
                    incident = Some(v)
                }
            });
            return show(
                json!({"event":found,"incident":incident,"interpretation":"Оценка отражает необычность наблюдения относительно профиля. Причина является гипотезой."}),
                json,
            );
        }
        if found.is_none() {
            read(&dir.join(INCIDENTS), ttl, |v| {
                if v["id"] == args[2] {
                    found = Some(v)
                }
            })
        }
        return show(found.ok_or_else(|| anyhow::anyhow!("unknown ID"))?, json);
    }
    let (mut follow, mut active, mut limit, mut severity) = (false, false, 50usize, None);
    let mut opts = args.iter().skip(1);
    while let Some(x) = opts.next() {
        match x.as_str() {
            "--follow" => follow = true,
            "--active" if !events => active = true,
            "--last" => {
                limit = opts
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("missing limit"))?
                    .parse()?
            }
            "--severity" => {
                severity = Some(
                    opts.next()
                        .ok_or_else(|| anyhow::anyhow!("missing severity"))?,
                )
            }
            _ => bail!("invalid option"),
        }
    }
    ensure!((1..=1000).contains(&limit));
    let mut seen = std::collections::VecDeque::new();
    loop {
        let mut rows = std::collections::VecDeque::new();
        let mut visit = |v: Value| {
            if severity.is_none_or(|s| v["severity"] == *s) {
                if rows.len() == limit {
                    rows.pop_front();
                }
                rows.push_back(v)
            }
        };
        if active {
            if let Value::Object(map) = file(&dir.join("incidents/active.json"))? {
                for v in map.into_values() {
                    visit(v)
                }
            }
        } else {
            read(&path, ttl, visit)
        }
        if !follow {
            return show(rows, json);
        }
        for row in rows {
            let key = format!("{}:{}:{}", row["id"], row["timestamp"], row["state"]);
            if !seen.contains(&key) {
                show(&row, json)?;
                if seen.len() == 2000 {
                    seen.pop_front();
                }
                seen.push_back(key)
            }
        }
        thread::sleep(Duration::from_secs(2))
    }
}
