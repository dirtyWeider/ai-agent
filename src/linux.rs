use super::*;
use std::{collections::HashMap, io::Read, os::unix::fs::MetadataExt};
type Batch = Vec<Metric>;
fn read(p: &str) -> String {
    let mut s = String::new();
    if fs::File::open(p)
        .and_then(|f| f.take(2097152).read_to_string(&mut s))
        .is_err()
    {
        s.clear()
    }
    s
}
fn files(p: &str) -> Vec<String> {
    fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .take(8192)
        .filter_map(|x| x.file_name().into_string().ok())
        .collect()
}
fn words(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
}
fn num(a: &[&str], i: usize) -> Option<u64> {
    a.get(i)?.parse().ok()
}
fn add(b: &mut Batch, n: &str, v: u64, u: &str) {
    b.push(Metric::new(n, v as f64, u))
}
#[derive(Default)]
pub struct Linux {
    last: HashMap<String, (Instant, Vec<u64>)>,
    seen: Map<String, String>,
    next: Map<String, u64>,
    pub errors: u64,
}
impl Linux {
    fn delta(&mut self, k: String, v: Vec<u64>) -> Option<(f64, Vec<u64>)> {
        let t = Instant::now();
        let (old, x) = self.last.insert(k, (t, v.clone()))?;
        if x.len() != v.len() {
            return None;
        }
        Some((
            t.duration_since(old).as_secs_f64(),
            v.iter()
                .zip(x)
                .map(|(a, b)| a.checked_sub(b))
                .collect::<Option<_>>()?,
        ))
    }
    pub fn collect(&mut self, c: &Config, elapsed: u64) -> Batch {
        let mut b = vec![];
        self.last.retain(|_, (t, _)| t.elapsed().as_secs() < 120);
        for (k, d) in [
            ("system", 60),
            ("cpu", 5),
            ("memory", 5),
            ("disk", 15),
            ("network", 5),
            ("processes", 15),
            ("openrc", 30),
        ] {
            if !c.on(k) || elapsed < *self.next.get(k).unwrap_or(&0) {
                continue;
            }
            self.next.insert(k.into(), elapsed + d);
            let t = Instant::now();
            let start = b.len();
            match k {
                "system" => system(&mut b),
                "cpu" => self.cpu(&mut b, &read("/proc/stat")),
                "memory" => memory(&mut b, &read("/proc/meminfo")),
                "disk" => self.disk(&mut b, &read("/proc/diskstats")),
                "network" => self.network(&mut b, &read("/proc/net/dev")),
                "processes" => self.processes(&mut b),
                _ => {
                    openrc(&mut b);
                    if b.len() > start {
                        let services = b[start..]
                            .iter()
                            .filter(|m| m.name == "openrc.running")
                            .map(|m| (m.labels["service"].clone(), m.value.to_string()))
                            .collect();
                        self.changes(&mut b, "openrc", services);
                    }
                }
            }
            if b.len() == start {
                self.errors += 1;
                b.push(Metric::new("agent.unavailable", 1., "bool").tag("collector", k))
            }
            if matches!(k, "cpu" | "memory" | "disk") {
                let p = if matches!(k, "disk" | "process" | "port") {
                    "io"
                } else {
                    k
                };
                for l in read(&format!("/proc/pressure/{p}")).lines() {
                    let a = words(l);
                    if let Some(v) = a
                        .get(1)
                        .and_then(|s| s.strip_prefix("avg10="))
                        .and_then(|x| x.parse().ok())
                    {
                        b.push(Metric::new(&format!("{k}.psi"), v, "percent").tag("mode", a[0]))
                    }
                }
            }
            b.push(
                Metric::new("agent.collector", t.elapsed().as_secs_f64() * 1000., "ms")
                    .tag("collector", k),
            );
        }
        let mut rates = vec![];
        for m in b.iter().filter(|m| {
            matches!(
                m.name.as_str(),
                "network.RetransSegs" | "memory.pgfault" | "memory.pgmajfault"
            )
        }) {
            if let Some((dt, d)) = self.delta(m.name.clone(), vec![m.value as u64]) {
                rates.push(Metric::new(
                    &format!("{}_rate", m.name),
                    d[0] as f64 / dt,
                    "events/s",
                ))
            }
        }
        b.extend(rates);
        let id = std::process::id().to_string();
        if let Some(p) = process(&id) {
            add(&mut b, "agent.rss", p.rss, "bytes");
            if let Some((s, v)) = self.delta("self".into(), vec![p.ticks]) {
                b.push(Metric::new("agent.cpu", pct(v[0], s), "percent"))
            }
        }
        add(&mut b, "agent.errors", self.errors, "counter");
        add(&mut b, "agent.uptime", elapsed, "s");
        b.truncate(16000);
        b
    }
    fn cpu(&mut self, b: &mut Batch, s: &str) {
        for l in s.lines() {
            let a = words(l);
            if a.is_empty() {
                continue;
            }
            if a[0].starts_with("cpu") && a.len() >= 9 {
                let Ok(v) = a[1..9]
                    .iter()
                    .map(|x| x.parse())
                    .collect::<Result<Vec<_>, _>>()
                else {
                    continue;
                };
                if let Some((_, v)) = self.delta(a[0].into(), v) {
                    let total = v.iter().sum::<u64>();
                    if total == 0 {
                        continue;
                    }
                    for (n, x) in [
                        "user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
                        "usage",
                    ]
                    .iter()
                    .zip(v.iter().copied().chain([total - v[3] - v[4]]))
                    {
                        let mut m = Metric::new(
                            &format!("cpu.{n}"),
                            100. * x as f64 / total as f64,
                            "percent",
                        );
                        if a[0] != "cpu" {
                            m = m.tag("core", &a[0][3..]);
                            m.analyze = false
                        }
                        b.push(m)
                    }
                }
            } else if matches!(a[0], "ctxt" | "procs_running" | "btime") {
                if let Some(v) = num(&a, 1) {
                    add(
                        b,
                        &format!("cpu.{}", a[0]),
                        v,
                        if a[0] == "ctxt" { "counter" } else { "count" },
                    )
                }
            }
        }
        for (n, v) in [1, 5, 15].iter().zip(words(&read("/proc/loadavg"))) {
            if let Ok(x) = v.parse() {
                b.push(Metric::new(&format!("cpu.load{n}"), x, "count"))
            }
        }
    }
    fn disk(&mut self, b: &mut Batch, s: &str) {
        let mut devices = Map::new();
        for l in s.lines() {
            let a = words(l);
            if a.len() < 14
                || a[2].starts_with("loop")
                || !Path::new("/sys/block").join(a[2]).exists()
            {
                continue;
            }
            let dev = a[2];
            devices.insert(dev.to_string(), String::new());
            let emit = |n: &str, x: f64, u: &str| {
                Metric::new(&format!("disk.{n}"), x, u).tag("device", dev)
            };
            if let Some(v) = num(&a, 11) {
                b.push(emit("queue", v as f64, "count"))
            }
            if let Some(v) = disk_values(&a) {
                if let Some((t, d)) = self.delta(format!("disk:{dev}"), v) {
                    for (i, n, u, f) in [
                        (0, "read_iops", "ops/s", 1.),
                        (1, "read", "B/s", 512.),
                        (3, "write_iops", "ops/s", 1.),
                        (4, "write", "B/s", 512.),
                        (6, "utilization", "percent", 0.1),
                    ] {
                        b.push(emit(n, d[i] as f64 * f / t, u))
                    }
                    if d[0] + d[3] > 0 {
                        b.push(emit(
                            "latency",
                            (d[2] + d[5]) as f64 / (d[0] + d[3]) as f64,
                            "ms",
                        ))
                    }
                }
            }
        }
        self.changes(b, "disk", devices);
        for l in read("/proc/self/mountinfo").lines().take(1024) {
            let Some((left, right)) = l.split_once(" - ") else {
                continue;
            };
            if !matches!(
                words(right).first().copied(),
                Some("ext4" | "ext3" | "xfs" | "btrfs" | "overlay" | "zfs" | "vfat" | "f2fs")
            ) {
                continue;
            }
            let a = words(left);
            if a.len() < 6 {
                continue;
            }
            let path = a[4].replace("\\040", " ");
            let Ok(p) = std::ffi::CString::new(path.as_str()) else {
                continue;
            };
            // SAFETY: p is NUL terminated and statvfs initializes out on success.
            let st = unsafe {
                let mut out = std::mem::zeroed();
                if libc::statvfs(p.as_ptr(), &mut out) != 0 {
                    continue;
                }
                out
            };
            let used = st.f_blocks.saturating_sub(st.f_bfree);
            for (n, v) in [
                ("total", st.f_blocks),
                ("free", st.f_bavail),
                ("used", used),
            ] {
                b.push(
                    Metric::new(&format!("disk.{n}"), v as f64 * st.f_frsize as f64, "bytes")
                        .tag("mount", &path),
                )
            }
            for (n, v, total) in [
                ("usage", used, st.f_blocks),
                ("inodes", st.f_files.saturating_sub(st.f_ffree), st.f_files),
            ] {
                if total > 0 {
                    b.push(
                        Metric::new(
                            &format!("disk.{n}"),
                            100. * v as f64 / total as f64,
                            "percent",
                        )
                        .tag("mount", &path),
                    )
                }
            }
            b.push(
                Metric::new(
                    "disk.readonly",
                    u8::from(a[5].starts_with("ro")).into(),
                    "bool",
                )
                .tag("mount", &path),
            )
        }
    }
    fn changes(&mut self, b: &mut Batch, k: &str, current: Map<String, String>) {
        let prefix = format!("{k}:");
        let init = self.seen.contains_key(&prefix);
        let mut old = Map::new();
        self.seen.retain(|key, v| {
            if let Some(x) = key.strip_prefix(&prefix) {
                if !x.is_empty() {
                    old.insert(x.to_owned(), v.clone());
                }
                false
            } else {
                true
            }
        });
        self.seen.insert(prefix.clone(), String::new());
        for (id, v) in current {
            let prev = old.remove(&id);
            if init && prev.as_ref() != Some(&v) {
                let action = if prev.is_none() { "new" } else { "changed" };
                b.push(
                    Metric::new(&format!("{k}.{action}"), 1., "bool")
                        .tag("id", &id)
                        .tag("state", &v),
                )
            }
            self.seen.insert(format!("{prefix}{id}"), v);
        }
        if matches!(k, "disk" | "process" | "port") {
            for id in old.keys() {
                b.push(Metric::new(&format!("{k}.removed"), 1., "bool").tag("id", id))
            }
        }
    }
    fn network(&mut self, b: &mut Batch, s: &str) {
        for l in s.lines().take(512) {
            let Some((iface, v)) = net_values(l) else {
                continue;
            };
            let rates = self.delta(format!("net:{iface}"), v.clone());
            for (i, n) in [
                "rx_bytes",
                "rx_packets",
                "rx_errors",
                "rx_dropped",
                "tx_bytes",
                "tx_packets",
                "tx_errors",
                "tx_dropped",
            ]
            .iter()
            .enumerate()
            {
                b.push(
                    Metric::new(&format!("network.{n}"), v[i] as f64, "counter")
                        .tag("interface", iface),
                );
                {
                    if let Some((t, d)) = &rates {
                        b.push(
                            Metric::new(
                                &format!("network.{n}_rate"),
                                d[i] as f64 / t,
                                if i % 4 == 0 { "B/s" } else { "packets/s" },
                            )
                            .tag("interface", iface),
                        )
                    }
                }
            }
        }
        let mut ports = Map::new();
        for proto in ["tcp", "tcp6", "udp", "udp6"] {
            let data = read(&format!("/proc/net/{proto}"));
            if data.is_empty() {
                continue;
            }
            let mut counts = [0; 3];
            for l in data.lines().skip(1) {
                let a = words(l);
                if a.len() < 4 {
                    continue;
                }
                if let Some(i) = ["01", "03", "06"].iter().position(|x| *x == a[3]) {
                    counts[i] += 1
                }
                if (proto.starts_with("tcp") && a[3] == "0A")
                    || (proto.starts_with("udp") && a[3] == "07")
                {
                    if let Some(port) = a[1]
                        .split(':')
                        .next_back()
                        .and_then(|x| u16::from_str_radix(x, 16).ok())
                    {
                        ports.insert(format!("{proto}:{port}"), String::new());
                    }
                }
            }
            if proto.starts_with("tcp") {
                for (n, x) in ["established", "syn_recv", "time_wait"].iter().zip(counts) {
                    b.push(
                        Metric::new(&format!("network.{n}"), x as f64, "count")
                            .tag("protocol", proto),
                    )
                }
            }
        }
        for p in ports.keys() {
            b.push(Metric::new("network.listen", 1., "bool").tag("socket", p))
        }
        self.changes(b, "port", ports);
        for n in ["count", "max"] {
            if let Ok(v) = read(&format!("/proc/sys/net/netfilter/nf_conntrack_{n}"))
                .trim()
                .parse()
            {
                add(b, &format!("network.conntrack_{n}"), v, "count")
            }
        }
        for pair in read("/proc/net/snmp")
            .lines()
            .collect::<Vec<_>>()
            .as_chunks::<2>()
            .0
        {
            for (key, x) in words(pair[0]).iter().zip(words(pair[1])) {
                if matches!(*key, "RetransSegs" | "InErrors") {
                    if let Ok(v) = x.parse() {
                        add(b, &format!("network.{key}"), v, "counter")
                    }
                }
            }
        }
        for n in ["route", "ipv6_route"] {
            for l in read(&format!("/proc/net/{n}"))
                .lines()
                .filter(|l| !l.starts_with("Iface"))
                .take(128)
            {
                b.push(Metric::new("network.route", 1., "bool").tag("entry", l))
            }
        }
    }
    fn processes(&mut self, b: &mut Batch) {
        let mut seen = Map::new();
        let mut top = [Vec::new(), Vec::new()];
        let mut zombie = 0;
        let mut blocked = 0;
        for id in files("/proc")
            .iter()
            .filter(|x| x.parse::<u32>().is_ok())
            .take(1024)
        {
            let Some(p) = process(id) else { continue };
            let key = format!("{id}:{}", p.start);
            seen.insert(key.clone(), String::new());
            zombie += u64::from(p.state == "Z");
            blocked += u64::from(p.state == "D");
            let metric = |n: &str, x: f64, u: &str| {
                Metric::new(n, x, u)
                    .tag("pid", id)
                    .tag("start_ticks", &p.start.to_string())
                    .tag("name", &p.name)
            };
            let mut info = metric("process.info", 1., "bool")
                .tag("state", &p.state)
                .tag("ppid", &p.parent)
                .tag("uid", &p.uid.to_string());
            if let Ok(path) = fs::read_link(format!("/proc/{id}/exe")) {
                let path = path.to_string_lossy();
                info = info.tag("exe", &path);
                if path.ends_with(" (deleted)") {
                    b.push(metric("process.deleted", 1., "bool"))
                }
            }
            b.push(info);
            b.push(metric("process.threads", p.threads as f64, "count"));
            let ram = metric("process.rss", p.rss as f64 / 1048576., "MiB");
            top[0].push(ram.clone());
            b.push(ram);
            if let Some((s, d)) = self.delta(format!("proc:{key}"), vec![p.ticks]) {
                let m = metric("process.cpu", pct(d[0], s), "percent");
                top[1].push(m.clone());
                b.push(m)
            }
        }
        if seen.is_empty() {
            return;
        }
        for mut group in top {
            group.sort_by(|x, y| y.value.total_cmp(&x.value));
            for (i, mut m) in group.into_iter().take(5).enumerate() {
                if m.name == "process.rss" {
                    if let Ok(dir) = fs::read_dir(format!("/proc/{}/fd", m.labels["pid"])) {
                        b.push(
                            Metric::new("process.fd", dir.take(65536).count() as f64, "count")
                                .tag("pid", &m.labels["pid"]),
                        )
                    }
                }
                m.name.push_str("_top");
                m.analyze = false;
                b.push(m.tag("rank", &(i + 1).to_string()))
            }
        }
        add(b, "process.zombies", zombie, "count");
        add(b, "process.blocked", blocked, "count");
        self.changes(b, "process", seen)
    }
}
fn pct(ticks: u64, s: f64) -> f64 {
    100. * ticks as f64 / s / unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64
}
struct Proc {
    name: String,
    state: String,
    parent: String,
    uid: u32,
    threads: u64,
    rss: u64,
    start: u64,
    ticks: u64,
}
fn process(id: &str) -> Option<Proc> {
    let dir = format!("/proc/{id}");
    let uid = fs::metadata(&dir).ok()?.uid();
    let s = read(&format!("{dir}/stat"));
    let (left, right) = s.rsplit_once(')')?;
    let a = words(right);
    Some(Proc {
        name: left.split_once('(')?.1.into(),
        state: a.first()?.to_string(),
        parent: a.get(1)?.to_string(),
        uid,
        threads: num(&a, 17)?,
        rss: num(&a, 21)? * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64,
        start: num(&a, 19)?,
        ticks: num(&a, 11)? + num(&a, 12)?,
    })
}
fn disk_values(a: &[&str]) -> Option<Vec<u64>> {
    [3, 5, 6, 7, 9, 10, 12].iter().map(|&i| num(a, i)).collect()
}
fn net_values(l: &str) -> Option<(&str, Vec<u64>)> {
    let (name, x) = l.rsplit_once(':')?;
    let a = words(x);
    Some((
        name.trim(),
        [0, 1, 2, 3, 8, 9, 10, 11]
            .iter()
            .map(|&i| num(&a, i))
            .collect::<Option<_>>()?,
    ))
}
fn memory(b: &mut Batch, s: &str) {
    let mut mem = Map::new();
    for l in s.lines() {
        let a = words(l);
        if let Some(v) = num(&a, 1) {
            let k = a[0].trim_end_matches(':');
            mem.insert(k, v);
            if matches!(
                k,
                "MemTotal"
                    | "MemAvailable"
                    | "Cached"
                    | "Buffers"
                    | "Active"
                    | "Inactive"
                    | "Slab"
                    | "Dirty"
                    | "Writeback"
                    | "SwapTotal"
            ) {
                add(b, &format!("memory.{k}"), v * 1024, "bytes")
            }
        }
    }
    for (k, f, n) in [
        ("MemTotal", "MemAvailable", "used"),
        ("SwapTotal", "SwapFree", "swap_used"),
    ] {
        if let (Some(t), Some(x)) = (mem.get(k), mem.get(f)) {
            let used = t.saturating_sub(*x);
            add(b, &format!("memory.{n}"), used * 1024, "bytes");
            if n == "used" && *t > 0 {
                b.push(Metric::new(
                    "memory.usage",
                    100. * used as f64 / *t as f64,
                    "percent",
                ))
            }
        }
    }
    for l in read("/proc/vmstat").lines() {
        let a = words(l);
        if let Some(v) = num(&a, 1) {
            if matches!(
                a[0],
                "pswpin" | "pswpout" | "pgfault" | "pgmajfault" | "oom_kill"
            ) {
                add(b, &format!("memory.{}", a[0]), v, "counter")
            }
        }
    }
}
fn system(b: &mut Batch) {
    let mut m = Metric::new("system.info", 1., "bool").tag("arch", std::env::consts::ARCH);
    for (k, p) in [
        ("hostname", "/proc/sys/kernel/hostname"),
        ("kernel", "/proc/sys/kernel/osrelease"),
        ("boot_id", "/proc/sys/kernel/random/boot_id"),
        ("product", "/sys/class/dmi/id/product_name"),
    ] {
        let v = read(p);
        if !v.is_empty() {
            m = m.tag(k, v.trim())
        }
    }
    if let Some(v) = read("/etc/os-release")
        .lines()
        .find_map(|x| x.strip_prefix("PRETTY_NAME="))
    {
        m = m.tag("os", v)
    }
    b.push(m);
    if let Some(x) = words(&read("/proc/uptime"))
        .first()
        .and_then(|x| x.parse().ok())
    {
        b.push(Metric::new("system.uptime", x, "s"))
    }
    let cores = read("/proc/stat")
        .lines()
        .filter(|x| x.starts_with("cpu"))
        .count();
    if cores > 1 {
        add(b, "system.cpus", cores as u64 - 1, "count")
    }
    // SAFETY: query only (modes=0). Traverse the OS-owned list before freeing it.
    unsafe {
        let mut t: libc::timex = std::mem::zeroed();
        let r = libc::adjtimex(&mut t);
        if r >= 0 {
            add(b, "system.synced", u64::from(r != libc::TIME_ERROR), "bool")
        }
        let mut head = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) == 0 {
            let mut p = head;
            while !p.is_null() {
                let a = (*p).ifa_addr;
                if !a.is_null() {
                    let ip = match (*a).sa_family as i32 {
                        libc::AF_INET => Some(
                            std::net::Ipv4Addr::from(
                                (*a.cast::<libc::sockaddr_in>())
                                    .sin_addr
                                    .s_addr
                                    .to_ne_bytes(),
                            )
                            .to_string(),
                        ),
                        libc::AF_INET6 => Some(
                            std::net::Ipv6Addr::from(
                                (*a.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr,
                            )
                            .to_string(),
                        ),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        b.push(Metric::new("system.ip", 1., "bool").tag("ip", &ip).tag(
                            "interface",
                            &std::ffi::CStr::from_ptr((*p).ifa_name).to_string_lossy(),
                        ))
                    }
                }
                p = (*p).ifa_next
            }
            libc::freeifaddrs(head)
        }
    }
}
fn openrc(b: &mut Batch) {
    if fs::read_dir("/run/openrc/started").is_err() {
        return;
    }
    for svc in files("/etc/init.d") {
        let up = Path::new("/run/openrc/started")
            .join(&svc)
            .symlink_metadata()
            .is_ok();
        b.push(Metric::new("openrc.running", u8::from(up).into(), "bool").tag("service", &svc))
    }
    for level in files("/etc/runlevels") {
        for svc in files(&format!("/etc/runlevels/{level}")) {
            b.push(
                Metric::new("openrc.autostart", 1., "bool")
                    .tag("service", &svc)
                    .tag("level", &level),
            )
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters() {
        let mut l = Linux::default();
        let mut b = vec![];
        l.cpu(&mut b, "cpu 1 0 0 1 0 0 0 0");
        l.cpu(&mut b, "cpu 2 0 0 2 0 0 0 0");
        assert!(b.iter().any(|m| m.name == "cpu.usage" && m.value == 50.));
        assert!(l.delta("cpu".into(), vec![0; 8]).is_none());
    }
    #[test]
    fn parse() {
        let mut b = vec![];
        memory(&mut b, "MemTotal: 10 kB\nMemAvailable: 4 kB");
        assert!(b
            .iter()
            .any(|m| m.name == "memory.used" && m.value == 6144.));
        assert_eq!(
            disk_values(&words("8 0 sda 1 2 3 4 5 6 7 8 9 10 11")).unwrap(),
            [1, 3, 4, 5, 7, 8, 10]
        );
        assert_eq!(
            net_values("eth0: 1 2 3 4 5 6 7 8 9 10 11 12").unwrap().1[4],
            9
        );
        assert!(process("nonexistent").is_none());
        assert!(read("/no/such/path").is_empty())
    }
}
