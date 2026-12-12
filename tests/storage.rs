use ai_monitor_agent::{history::*, *};
use serde_json::json;
use std::{fs, process::Command, thread, time::Duration};
#[test]
fn limits() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join(uuid());
    let p = dir.join(EVENTS);
    fs::create_dir_all(p.parent().unwrap())?;
    fs::write(&p, "{broken")?;
    for i in 0..50 {
        append(&p, &[json!({"timestamp":now(),"n":i})], 512, 60, true)?
    }
    assert!(p.metadata()?.len() + p.with_extension("old").metadata()?.len() <= 512);
    let mut rows = vec![];
    read(&p, 60, |v| rows.push(v));
    assert_eq!(rows.last().unwrap()["n"], 49);
    append(&p, &[json!({"timestamp":now()-1000})], 512, 60, false)?;
    read(&p, 60, |v| assert!(v.get("n").is_some()));
    fs::remove_dir_all(dir)?;
    Ok(())
}
#[test]
fn upgrade() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(uuid());
    let store = d.join("db");
    fs::create_dir_all(&store)?;
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700))?;
    let p = d.join("agent.toml");
    fs::write(
        &p,
        include_str!("fixtures/v01.toml").replace("/var/lib/ai-monitor", store.to_str().unwrap()),
    )?;
    fs::copy("configs/rules.toml", d.join("rules.toml"))?;
    fs::write(store.join("id"), "original")?;
    fs::write(
        store.join("state.json"),
        r#"{"engine":{"states":{},"models":{}},"logs":{"offsets":{},"known":{}},"lost":2,"sent":3}"#,
    )?;
    fs::write(
        store.join("events.json"),
        serde_json::to_vec(&vec![analysis::event(
            "old", "critical", "firing", "demo", 1.,
        )])?,
    )?;
    let run = |cmd: &str| {
        let mut x = Command::new(env!("CARGO_BIN_EXE_ai-monitor-agent"));
        x.env("AI_MONITOR_CONFIG", &p).args(cmd.split_whitespace());
        x
    };
    for i in 0..2 {
        let mut child = run("run").spawn()?;
        thread::sleep(Duration::from_secs(1));
        for cmd in [
            "learning pause",
            "learning resume",
            "health --json",
            "anomaly models --json",
            "doctor --json",
            "events --last 1 --json",
            "incidents --active --json",
            "forecast --json",
        ] {
            let o = run(cmd).output()?;
            assert!(o.status.success(), "{cmd} {:?}", o.stderr);
            if cmd.ends_with("json") {
                serde_json::from_slice::<serde_json::Value>(&o.stdout)?;
            }
        }
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        assert!(child.wait()?.success());
        assert_eq!(fs::read_to_string(store.join("id"))?, "original");
        if i == 0 {
            assert!(store.join("state.v01").exists());
            assert!(fs::read_to_string(store.join(EVENTS))?.contains("old"));
            fs::write(store.join("state.json"), "{invalid")?
        } else {
            assert!(store.join("state.corrupt").exists())
        }
    }
    fs::remove_dir_all(d)?;
    Ok(())
}
