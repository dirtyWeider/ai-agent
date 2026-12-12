use ai_monitor_agent::{analysis::*, correlation::*, forecast::*, *};
fn cpu(load: f64) -> Vec<Metric> {
    [
        ("usage", load),
        ("user", load * 0.7),
        ("system", load * 0.3),
        ("idle", 100. - load),
        ("irq", load * 0.08),
    ]
    .into_iter()
    .map(|(k, x)| Metric::new(&format!("cpu.{k}"), x, "percent"))
    .collect()
}
fn config(algorithm: &str) -> Analysis {
    Analysis {
        learning_period_days: 0,
        ml: Ml {
            algorithm: algorithm.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}
#[test]
fn labelled_replay() {
    for alg in ["statistical", "half_space_trees", "hybrid"] {
        let a = config(alg);
        let mut engine = Engine::default();
        let r = Rules::default();
        for n in 0..256 {
            engine.run(&r, &mut cpu(12. + (n * 17 % 7) as f64), &a, n * 5);
        }
        let mut tp = 0;
        let mut fp = 0;
        let mut tn = 0;
        let mut missed = 0;
        let mut delays = vec![];
        for n in 0..240 {
            let positive = (40..70).contains(&n) || (140..165).contains(&n);
            let load = match n {
                10 | 100 => 95.,
                40..70 => 90.,
                140..165 => 58.,
                _ => 12. + (n * 13 % 7) as f64,
            };
            let pred = !engine.run(&r, &mut cpu(load), &a, (256 + n) * 5).is_empty();
            if n == 10 || n == 100 {
                assert!(!pred)
            }
            match (positive, pred) {
                (true, true) => {
                    tp += 1;
                    if delays.len() == usize::from(n >= 140) {
                        delays.push((n - if n >= 140 { 140 } else { 40 }) * 5)
                    }
                }
                (false, true) => fp += 1,
                (false, false) => tn += 1,
                _ => missed += 1,
            }
        }
        println!("{alg} tp={tp} fp={fp} tn={tn} fn={missed} precision={:.3} recall={:.3} f1={:.3} fpr={:.3} delays={delays:?} state={}",tp as f64/(tp+fp)as f64,tp as f64/(tp+missed)as f64,2.*tp as f64/(2*tp+fp+missed)as f64,fp as f64/(fp+tn)as f64,serde_json::to_vec(&engine).unwrap().len());
        assert!(tp > 0 && fp < 25)
    }
}
#[test]
fn multidimensional() {
    let mut f = ml::Forest::default();
    let c = Ml::default();
    for n in 0..128 {
        let v = if n % 2 == 0 { 0.05 } else { 0.95 };
        assert!(f
            .observe_vector(&[Some(v), Some(v)], &c, n, false, 0)
            .is_none())
    }
    let mut restored: ml::Forest =
        serde_json::from_slice(&serde_json::to_vec(&f).unwrap()).unwrap();
    let score = |f: &mut ml::Forest, x| {
        f.observe_vector(&[Some(0.95), Some(x)], &c, 129, true, 0)
            .unwrap()
    };
    assert!(score(&mut f, 0.05) > score(&mut f, 0.95));
    assert_eq!(score(&mut f, 0.05), score(&mut restored, 0.05));
    assert!(f
        .observe_vector(&[None, Some(0.)], &c, 130, false, 0)
        .is_none());
    assert!(f
        .observe_vector(&[Some(0.), Some(0.)], &c, 1, false, 0)
        .is_none())
}
fn signal(m: Metric) -> Event {
    let mut e = event("anomaly", "warning", "firing", &m.key(), 0.98);
    e.metric = Some(m);
    e.detector = "statistical".into();
    e
}
#[test]
fn isolation() {
    let mut c = Correlator::default();
    let a = config("hybrid");
    let mut b = cpu(96.);
    b.push(Metric::new("process.cpu", 81., "percent").tag("name", "worker"));
    let mut ev: Vec<_> = b[..5].iter().cloned().map(signal).collect();
    for d in ["sda", "sdb"] {
        ev.push(signal(
            Metric::new("disk.latency", 32., "ms").tag("device", d),
        ))
    }
    let out = c.step(&ev, &b, &a, 100);
    assert_eq!(out.len(), 3);
    let i = &c.active["cpu"];
    assert_eq!(i.related_events.len(), 5);
    assert_eq!(i.root_cause.process.as_deref(), Some("worker"));
    assert_eq!(i.state, "firing");
    assert!(c.step(&ev, &b, &a, 101).is_empty());
    assert_eq!(
        c.step(&[signal(b[0].clone())], &b, &a, 115)[0].state,
        "updated"
    );
    assert_eq!(c.step(&[], &[], &a, 150)[0].state, "resolved");
    assert!(c.active.is_empty());
    assert!(c.step(&ev, &b, &a, 155).is_empty())
}
#[test]
fn critical_and_service() {
    let a = config("hybrid");
    let r = Rules::parse(include_str!("../configs/rules.toml")).unwrap();
    let mut e = Engine::default();
    let mut b = vec![
        Metric::new("kernel.oom_kill", 1., "count"),
        Metric::new("kernel.io_error", 1., "count"),
        Metric::new("openrc.changed", 1., "bool")
            .tag("id", "demo")
            .tag("state", "0"),
        Metric::new("ssh.failed_login", 21., "count").tag("source_ip", "192.0.2.1"),
    ];
    let ev = e.run(&r, &mut b, &a, 1);
    let out = Correlator::default().step(&ev, &b, &a, 1);
    assert_eq!(out.iter().filter(|i| i.severity == "critical").count(), 2);
    assert!(out.iter().any(|i| i.root_cause.kind == "service_stopped"));
    assert!(out.iter().any(|i| i.family == "ssh"))
}
#[test]
fn growing() {
    let mut f = Trends::default();
    let mut out = vec![];
    for t in 0..20 {
        let b = [
            "disk.usage",
            "disk.inodes",
            "process.rss",
            "memory.usage",
            "disk.latency",
            "syslog.errors",
            "network.RetransSegs_rate",
        ]
        .map(|k| Metric::new(k, 40. + t as f64, "count"));
        out = f.update(&b, t * 60)
    }
    assert_eq!(out.len(), 7);
    assert!(out.iter().any(|v| v.finding == "possible_memory_leak"));
    assert!(out
        .iter()
        .filter_map(|v| v.eta_seconds)
        .all(|s| (s - 2460.).abs() < 1.));
    assert!(out.iter().all(|v| v.quality > 0.99))
}
#[test]
fn process_and_ip_churn() {
    let mut engine = Engine::default();
    let a = config("hybrid");
    let r = Rules::parse(include_str!("../configs/rules.toml")).unwrap();
    for i in 0..100 {
        let mut b = vec![];
        for j in 0..50 {
            let id = (i * 50 + j).to_string();
            b.push(Metric::new("process.rss", 10., "MiB").tag("pid", &id));
            b.push(Metric::new("ssh.failed_login", 1., "count").tag("source_ip", &id))
        }
        engine.run(&r, &mut b, &a, i * 5);
    }
    assert!(engine.models.len() <= 96);
    assert!(engine.forests.len() <= 12);
    assert!(
        serde_json::to_value(engine).unwrap()["states"]
            .as_object()
            .unwrap()
            .len()
            <= 2048
    )
}
#[test]
fn selective_freeze_and_pause() {
    let a = config("statistical");
    let mut e = Engine::default();
    let r = Rules::parse(include_str!("../configs/rules.toml")).unwrap();
    for t in 1..16 {
        let mut b = cpu(30.);
        b.push(Metric::new("memory.usage", 95., "percent"));
        b.push(Metric::new("kernel.oom_kill", 1., "count"));
        e.run(&r, &mut b, &a, t);
    }
    assert!(e.models[&cpu(30.)[0].key()].ready(16, 0));
    assert!(!e.models["memory:memory.usage:{}"].ready(16, 0));
    e.paused = true;
    for t in 16..32 {
        e.run(
            &r,
            &mut vec![Metric::new("disk.usage", 10., "percent")],
            &a,
            t,
        );
    }
    assert!(!e.models["disk:disk.usage:{}"].ready(32, 0));
}
#[test]
fn ssh_followup() {
    let a = config("hybrid");
    let mut c = Correlator::default();
    let mut e = signal(Metric::new("ssh.failed_login", 30., "count").tag("source_ip", "192.0.2.1"));
    e.detector = "rule".into();
    let t = now();
    c.step(&[e], &[], &a, t);
    let other = Metric::new("ssh.login", 1., "count").tag("source_ip", "192.0.2.2");
    assert!(c.step(&[], &[other], &a, t + 1).is_empty());
    let same = Metric::new("ssh.login", 1., "count").tag("source_ip", "192.0.2.1");
    assert_eq!(
        c.step(&[], &[same], &a, t + 2)[0].root_cause.kind,
        "login_after_failures"
    )
}
