use super::*;
pub mod half_space_trees;
pub use half_space_trees::Forest;
pub const CPU: &[&str] = &[
    "cpu.usage",
    "cpu.user",
    "cpu.system",
    "cpu.idle",
    "cpu.iowait",
    "cpu.steal",
    "cpu.irq",
    "cpu.softirq",
    "cpu.psi",
];
const MEM: &[&str] = &[
    "memory.usage",
    "memory.MemAvailable",
    "memory.swap_used",
    "memory.pgfault_rate",
    "memory.pgmajfault_rate",
    "memory.psi",
];
const DISK: &[&str] = &[
    "disk.read",
    "disk.write",
    "disk.latency",
    "disk.queue",
    "disk.utilization",
    "disk.psi",
];
const NET: &[&str] = &[
    "network.rx_bytes_rate",
    "network.tx_bytes_rate",
    "network.rx_packets_rate",
    "network.tx_packets_rate",
    "network.rx_errors_rate",
    "network.tx_errors_rate",
    "network.rx_dropped_rate",
    "network.tx_dropped_rate",
    "network.established",
    "network.syn_recv",
    "network.time_wait",
    "network.RetransSegs_rate",
];
const SEC: &[&str] = &[
    "ssh.failed_login",
    "ssh.login",
    "ssh.new_ip",
    "ssh.invalid_user",
    "syslog.errors",
];
pub fn normalize(m: &Metric, x: f64) -> f64 {
    if m.unit == "percent" {
        return (x / 100.).clamp(0., 1.);
    }
    let scale = match m.unit.as_str() {
        "bytes" => 1e9,
        "B/s" => 1e6,
        "packets/s" => 1e3,
        "ms" => 10.,
        _ => 10.,
    };
    x.max(0.) / (x.max(0.) + scale)
}
pub struct Vector {
    pub anchor: Metric,
    pub values: Vec<Option<f64>>,
}
pub fn vectors(b: &[Metric]) -> Map<String, Vector> {
    let mut groups = Map::new();
    for (family, names, label) in [
        ("cpu", CPU, ""),
        ("memory", MEM, ""),
        ("security", SEC, ""),
        ("disk", DISK, "device"),
        ("network", NET, "interface"),
    ] {
        let mut sums = vec![None; names.len()];
        let mut devices: Map<String, Vec<Option<f64>>> = Map::new();
        for m in b.iter().filter(|m| !m.labels.contains_key("core")) {
            let Some(i) = names.iter().position(|&n| n == m.name) else {
                continue;
            };
            let row = if let Some(id) = m.labels.get(label) {
                if devices.len() >= 4 && !devices.contains_key(id) {
                    continue;
                }
                devices
                    .entry(id.clone())
                    .or_insert_with(|| vec![None; names.len()])
            } else {
                &mut sums
            };
            *row[i].get_or_insert(0.) += m.value
        }
        if label.is_empty() {
            devices.insert(String::new(), vec![None; names.len()]);
        }
        for (id, row) in devices {
            let mut anchor = Metric::new(&format!("{family}.multivariate"), 1., "ratio");
            if !id.is_empty() {
                anchor = anchor.tag(label, &id)
            }
            let values: Vec<_> = row
                .into_iter()
                .enumerate()
                .map(|(i, x)| {
                    x.or(sums[i]).and_then(|v| {
                        b.iter()
                            .find(|m| m.name == names[i])
                            .map(|m| normalize(m, v))
                    })
                })
                .collect();
            if values.iter().flatten().count() >= 2 {
                groups.insert(correlation::resource(&anchor), Vector { anchor, values });
            }
        }
    }
    groups
}
