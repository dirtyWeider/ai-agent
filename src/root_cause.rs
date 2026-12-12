use super::*;
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Cause {
    pub version: u8,
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    pub process: Option<String>,
    pub explanation: String,
}
pub fn edges(f: &str) -> (&'static [&'static str], &'static str, &'static str) {
    match f {
        "cpu" => (
            &[
                "cpu.usage",
                "cpu.user",
                "cpu.system",
                "cpu.idle",
                "cpu.irq",
                "cpu.steal",
                "cpu.psi",
                "cpu.procs_running",
                "process.cpu",
                "agent.cpu",
            ],
            "плановая задача или нагрузка ядра",
            "Сравните top процессов, steal и PSI",
        ),
        "memory" => (
            &[
                "memory.usage",
                "memory.MemAvailable",
                "memory.swap_used",
                "memory.psi",
                "process.rss",
                "kernel.oom_kill",
                "memory.growing",
            ],
            "файловый кеш или лимит памяти",
            "Проверьте RSS в динамике и лимиты cgroup",
        ),
        "disk" => (
            &[
                "disk.latency",
                "disk.queue",
                "disk.utilization",
                "disk.usage",
                "disk.inodes",
                "cpu.iowait",
                "disk.psi",
                "kernel.io_error",
            ],
            "фоновая запись или проблема устройства",
            "Сопоставьте очередь, задержку и сообщения ядра",
        ),
        "network" => (
            &[
                "network.rx_bytes_rate",
                "network.tx_bytes_rate",
                "network.established",
                "network.syn_recv",
                "network.RetransSegs_rate",
                "network.rx_errors_rate",
            ],
            "штатный пик запросов или потери пакетов",
            "Сравните состояния TCP и ошибки интерфейса",
        ),
        "ssh" => (
            &[
                "ssh.failed_login",
                "ssh.login",
                "ssh.invalid_user",
                "ssh.new_ip",
                "ssh.root",
            ],
            "ошибка учётных данных",
            "Проверьте успешные входы с того же адреса",
        ),
        "openrc" => (
            &[
                "openrc.changed",
                "openrc.running",
                "process.removed",
                "port.removed",
                "syslog.errors",
                "cpu.usage",
                "memory.usage",
            ],
            "плановое обновление службы",
            "Сверьте rc-service status с журналами",
        ),
        _ => (&[], "недостаточно наблюдений", "Проверьте исходные события"),
    }
}
pub fn infer(i: &mut correlation::Incident, f: &str) {
    let (deps, alt, action) = edges(f);
    let val = |name: &str| {
        i.evidence
            .iter()
            .filter(|m| m.name == name)
            .map(|m| m.value)
            .reduce(f64::max)
    };
    let high = |name: &str, x: f64| val(name).is_some_and(|v| v > x);
    let mut process = None;
    let (kind, msg) = match f {
        "cpu" if high("cpu.steal", 10.) => (
            "vm_contention",
            "Высокий steal может указывать на конкуренцию за vCPU",
        ),
        "cpu" if high("process.cpu", 30.) && high("cpu.usage", 20.) => {
            process = i
                .evidence
                .iter()
                .filter(|m| m.name == "process.cpu")
                .max_by(|a, b| a.value.total_cmp(&b.value))
                .and_then(|m| m.labels.get("name").cloned());
            (
                "cpu_intensive_process",
                "Рост CPU совпадает с нагрузкой процесса",
            )
        }
        "cpu" if high("cpu.system", 30.) => ("kernel_load", "Значительная доля системного времени"),
        "cpu" if high("cpu.procs_running", 8.) && high("cpu.psi", 5.) => {
            ("runnable_pressure", "Очередь процессов и ожидание CPU")
        }
        "memory" if high("kernel.oom_kill", 0.) || high("memory.usage", 90.) => (
            "memory_pressure",
            "Наблюдается OOM или мало доступной памяти",
        ),
        "memory" if high("memory.growing", 0.) => {
            ("possible_leak", "Устойчивый рост требует проверки RSS")
        }
        "disk" if high("disk.usage", 90.) || high("disk.inodes", 90.) => {
            ("capacity_pressure", "Мало свободного места или inode")
        }
        "disk" if high("disk.latency", 20.) && high("disk.queue", 0.) => {
            ("io_contention", "Рост задержки сопровождается очередью")
        }
        "network" if high("network.syn_recv", 100.) && high("network.RetransSegs_rate", 10.) => (
            "possible_abuse",
            "Много незавершённых соединений и повторных передач, возможна перегрузка или атака",
        ),
        "network"
            if high("network.established", 50.)
                && val("network.syn_recv").is_some_and(|x| x < 10.) =>
        {
            ("traffic_load", "Активны установленные соединения")
        }
        "ssh" if high("ssh.failed_login", 0.) && high("ssh.login", 0.) => (
            "login_after_failures",
            "Ошибки и успешный вход с одного адреса в окне",
        ),
        "ssh" if high("ssh.failed_login", 0.) => {
            ("repeated_auth_failures", "Серия ошибок аутентификации")
        }
        "openrc"
            if i.evidence.iter().any(|m| {
                m.name == "openrc.changed" && m.labels.get("state").is_some_and(|v| v == "0")
            }) =>
        {
            ("service_stopped", "Служба перешла в неактивное состояние")
        }
        _ => ("unknown", "Недостаточно независимых признаков для вывода"),
    };
    i.missing = deps
        .iter()
        .filter(|n| val(n).is_none())
        .map(|n| n.to_string())
        .collect();
    i.confidence = if kind == "unknown" {
        0.
    } else {
        (0.25 + 0.1 * (deps.len() - i.missing.len()) as f64).min(0.9)
    };
    i.root_cause = Cause {
        version: 1,
        kind: kind.into(),
        status: "hypothesis".into(),
        process,
        explanation: msg.into(),
    };
    i.alternatives = vec![alt.into()];
    i.recommendations = vec![action.into()]
}
