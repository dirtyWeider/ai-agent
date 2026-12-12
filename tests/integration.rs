use ai_monitor_agent::{analysis::*, logs::*, *};
use std::{fs, path::Path, process::Command, thread, time::Duration};
fn cfg() -> Config {
    Config::load(Path::new("configs/agent.toml")).unwrap()
}
#[test]
fn rotation_and_rules() {
    let mut c = cfg();
    let dir = std::env::temp_dir().join(uuid());
    fs::create_dir(&dir).unwrap();
    let path = dir.join("messages");
    c.logging.paths = Some(vec![path.to_string_lossy().into()]);
    fs::write(&path, include_str!("fixtures/messages")).unwrap();
    let mut l = Logs::default();
    let mut b = vec![];
    l.poll(&c, &mut b);
    assert!(b.iter().any(|m| m.name == "ssh.failed_login"
        && m.value == 2.
        && m.labels["source_ip"] == "192.0.2.1"));
    let r = Rules::parse(&include_str!("../configs/rules.toml").replace("count = 20", "count = 2"))
        .unwrap();
    let mut e = Engine::default();
    assert_eq!(e.run(&r, &mut b, &c.analysis, 100).len(), 2);
    let mut restored: Engine = serde_json::from_slice(&serde_json::to_vec(&e).unwrap()).unwrap();
    assert!(restored.run(&r, &mut b, &c.analysis, 101).is_empty());
    b.clear();
    l.poll(&c, &mut b);
    assert_eq!(b.len(), 1);
    fs::rename(&path, dir.join("old")).unwrap();
    fs::write(&path, "kernel: watchdog timeout\n").unwrap();
    l.poll(&c, &mut b);
    assert!(b.iter().any(|m| m.name == "kernel.watchdog"));
    fs::write(&path, "segfault\n").unwrap();
    l.poll(&c, &mut b);
    assert!(b.iter().any(|m| m.name == "kernel.segfault"));
    fs::remove_dir_all(dir).unwrap()
}
#[test]
fn validation() {
    assert!(Rules::parse("[[rule]]\nid='x'").is_err());
    assert!(toml::from_str::<Config>("bogus=true").is_err());
    assert!(plugins::trusted(Path::new("/tmp")).is_err())
}
#[test]
fn restart() {
    let d = std::env::temp_dir().join(uuid());
    fs::create_dir(&d).unwrap();
    let p = d.join("agent.toml");
    fs::write(
        &p,
        include_str!("../configs/agent.toml")
            .replace("/var/lib/ai-monitor", d.join("db").to_str().unwrap()),
    )
    .unwrap();
    fs::copy("configs/rules.toml", d.join("rules.toml")).unwrap();
    let mut previous = None;
    for _ in 0..2 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ai-monitor-agent"))
            .env("AI_MONITOR_CONFIG", &p)
            .arg("run")
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_secs(1));
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        assert!(child.wait().unwrap().success());
        let id = fs::read(d.join("db/id")).unwrap();
        if let Some(ref old) = previous {
            assert_eq!(old, &id)
        }
        previous = Some(id);
        assert!(d.join("db/state.json").exists())
    }
    fs::remove_dir_all(d).unwrap()
}
#[test]
fn flood() {
    let c = cfg();
    let mut e = Engine::default();
    let rules = Rules::default();
    for i in 0..10000 {
        e.run(
            &rules,
            &mut vec![Metric::new("cpu.usage", 1., "percent").tag("id", &i.to_string())],
            &c.analysis,
            10,
        );
    }
    assert_eq!(e.models.len(), 512)
}
#[test]
fn plugin_limits() {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::current_dir().unwrap().join("target").join(uuid());
    fs::create_dir_all(&d).unwrap();
    let path = d.join("dell-perc");
    let p = d.join("dell-perc.toml");
    fs::write(
        &p,
        include_str!("../plugins/examples/dell-perc.toml")
            .replace(
                "/usr/local/lib/ai-monitor/plugins/dell-perc",
                path.to_str().unwrap(),
            )
            .replace("2s", "1s"),
    )
    .unwrap();
    for (body, error) in [
        ("echo broken", "invalid plugin JSON"),
        ("sleep 10", "plugin timeout"),
        ("yes", "plugin output limit"),
    ] {
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(plugins::load(&p)
            .unwrap()
            .run()
            .unwrap_err()
            .to_string()
            .contains(error));
    }
    fs::write(&path, include_str!("../plugins/examples/dell-perc")).unwrap();
    fs::write(
        d.join("perc.json"),
        include_str!("../plugins/examples/perc.json"),
    )
    .unwrap();
    assert_eq!(plugins::load(&p).unwrap().run().unwrap().len(), 1);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(plugins::load(&p).is_err());
    fs::remove_dir_all(d).unwrap()
}
