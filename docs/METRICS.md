# Метрики

Все метрики содержат name, value, type (gauge, counter, boolean), unit, timestamp (секунды Unix), labels, source, description и analyze. Неизвестные значения пропускаются. agent.unavailable указывает на отсутствие источника в целом. Частичные ограничения смотрите через doctor и права на /proc.

| Семейство | Интервал | Примеры и особенности |
|---|---:|---|
| system | 60 с | info, uptime, cpus, synced и ip. DMI product может указывать на гипервизор. ID хранится в конверте пакета |
| cpu | 5 с | usage, idle, user, iowait, system, steal, irq, softirq в процентах. Для отдельных ядер есть core. btime в секундах Unix |
| memory | 5 с | MemTotal, MemAvailable, used, swap_used в байтах, usage в процентах, pgfault и oom_kill |
| disk | 15 с | usage и inodes по mount, queue, read и write в байтах/с, latency в мс по device. Устройства из /sys/block без суммирования разделов |
| network | 5 с | rx_bytes_rate и tx_bytes_rate по interface, TCP-состояния, UDP InErrors, маршруты из proc, listen по протоколу и порту. port.new после первого снимка |
| process | 15 с | info, rss в МиБ, cpu, threads, zombies, blocked, deleted, top-5. fd для пяти крупнейших по памяти. PID различается по start_ticks от загрузки |
| openrc | 30 с | running и autostart, new и changed. Короткий рестарт между снимками может быть пропущен |
| ssh, auth, kernel, syslog | 5 с | failed_login, login, root, new_ip, off_hours (00–04 по времени строки BSD syslog), sudo, oom_kill, io_error, errors |
| agent | 5 с | rss в байтах, cpu, uptime, collector в мс, errors, lost, sent, queue_batches, queue_bytes, storage_bytes (очередь и снимок), profiles, connected |

Скорости пропускаются после сброса. PSI показывает avg10. Значения process.cpu могут превышать 100% на многоядерной машине. Метрики с высокой кардинальностью ограничены. Порядок обхода /proc не гарантируется, поэтому топ относится к выборке до 1024 процессов. Снимок CLI не включает результаты фоновых плагинов и длительного анализа.

## Версия 0.2

Добавлены network.RetransSegs_rate, memory.pgfault_rate и memory.pgmajfault_rate (событий в секунду), скорости ошибок и потерь интерфейсов, process.removed и port.removed по разнице снимков. anomaly.score относится к отдельному ряду, anomaly.hst к группе признаков. Векторы и нормализация перечислены в src/ml/mod.rs. PSI и TCP при нескольких режимах или стеках суммируются перед нормализацией. Причины недоступности конкретного признака не всегда различимы. Новые прогнозы доступны через forecast.json и CLI.
