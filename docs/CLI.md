# Работа в терминале

Запускайте ai-monitor-agent с командами ниже. --help и version работают до установки. Для автоматизации добавьте --json к запросу данных. Обычная выдача содержит форматированные записи или таблицу. top обновляется каждые 5 секунд, выход через Ctrl+C. top показывает собственную выборку CLI.

```sh
ai-monitor-agent status --json
ai-monitor-agent health
ai-monitor-agent doctor
ai-monitor-agent metrics --json
ai-monitor-agent top
ai-monitor-agent events --severity critical --last 20
ai-monitor-agent events --follow
ai-monitor-agent incidents --active
ai-monitor-agent incidents --follow --json
ai-monitor-agent incident show ID
ai-monitor-agent anomaly explain ID
ai-monitor-agent anomaly status
ai-monitor-agent anomaly models --json
ai-monitor-agent learning status
ai-monitor-agent forecast
```

Замените ID значением из events или incidents. По умолчанию выдаются последние 50 записей, --last принимает 1–1000. Follow опрашивает журнал раз в 2 с, под большой нагрузкой увеличьте --last. health и status читают один снимок, stale означает возраст более 15 секунд. doctor проверяет права текущего пользователя, dev_null, конфигурацию и доступные источники. Для проверки реальных прав повторите от имени службы.

```sh
su -s /bin/sh ai-monitor -c 'ai-monitor-agent doctor'
su -s /bin/sh ai-monitor -c 'ai-monitor-agent learning pause'
su -s /bin/sh ai-monitor -c 'ai-monitor-agent learning resume'
```

Флаг paused проверяется раз за такт. Для сброса остановите службу, выполните от имени ai-monitor команду anomaly reset, снова запустите службу. История при этом сохраняется.
