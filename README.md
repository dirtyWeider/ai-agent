# AI Monitor Agent 0.2

**Обновление с версии 0.1** — [пошаговая инструкция и откат](docs/MIGRATION.md).

Новая версия объединяет сигналы в инциденты, сохраняет историю, строит проверяемые гипотезы и прогнозы. По умолчанию работает hybrid. Модели обучаются на CPU без внешнего сервиса.

[Обучение](docs/ML.md) · [корреляция](docs/CORRELATION.md) · [причины](docs/ROOT_CAUSE.md) · [инциденты](docs/INCIDENTS.md) · [прогнозы](docs/FORECAST.md) · [CLI](docs/CLI.md) · [испытания](docs/TESTING.md)

```sh
ai-monitor-agent events --last 20
ai-monitor-agent incidents --active
ai-monitor-agent learning status
ai-monitor-agent forecast
ai-monitor-agent top
```

Локальный агент наблюдения Linux для Alpine и OpenRC. Работает без Core. Собирает системные показатели, разбирает файловые журналы SSH и ядра, применяет правила TOML и оценивает отклонения от локальной нормы. Входящих портов нет. Служба не изменяет настройки сервера.

## Установка на Alpine x86_64

В каталоге артефактов GitHub Actions скачайте архив своей архитектуры и SHA256SUMS. Сверьте хеш. На VM с OpenRC выполните от root в отдельном каталоге

```sh
grep 'x86_64-musl.tar.gz$' SHA256SUMS | sha256sum -c -
tar xzf ai-monitor-agent-linux-x86_64-musl.tar.gz
sh scripts/install.sh
rc-update add ai-monitor-agent default
rc-service ai-monitor-agent start
rc-service ai-monitor-agent status
su -s /bin/sh ai-monitor -c 'ai-monitor-agent doctor'
su -s /bin/sh ai-monitor -c 'ai-monitor-agent status'
ai-monitor-agent metrics --json
```

Установка сохраняет существующие TOML и conf.d. После обновления выполните `rc-service ai-monitor-agent restart`. Для удаления из каталога распакованного архива запустите `sh scripts/uninstall.sh`. Данные, пользователь, конфигурация и пользовательские плагины сохраняются.

## Сборка из Git

Нужны актуальный Rust stable, C-компилятор и musl-tools на Linux. На хосте соответствующей архитектуры из корня проекта

```sh
target=$(uname -m)-unknown-linux-musl
rustup target add "$target"
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --target "$target"
sh scripts/install.sh "target/$target/release/ai-monitor-agent"
```

Rust и компилятор нужны только при сборке. Последняя команда требует root на Alpine. На x86_64 для проверки отключения и возврата Core запустите `sh tests/reconnect.sh` из доверенного рабочего каталога. Нужны Node.js и OpenSSL только на тестовом хосте. Тест создаёт временный CA и слушает только 127.0.0.1 на порту 18443.

## Работа

Основной файл /etc/ai-monitor/agent.toml можно переопределить переменной AI_MONITOR_CONFIG. Настройте agent.name. Профиль служит меткой. В секции collectors выключите ненужные источники, в logging добавьте при необходимости `paths = ["/var/log/messages"]`. Проверьте права чтения от имени ai-monitor. Режим observe обязателен. Core выключен по умолчанию.

* `ai-monitor-agent version`, `detect`, `metrics --json` показывают версию, окружение и разовый снимок. Скорости доступны службе после двух замеров.
* `ai-monitor-agent config validate` и `ai-monitor-agent rules validate` проверяют TOML. Правила из соседнего rules.toml и плагины перечитываются каждые пять секунд. Для остальных настроек перезапустите службу.
* От имени ai-monitor запустите `ai-monitor-agent run` на переднем плане при остановленной службе. События выводятся как JSON. В OpenRC последний пакет доступен в /var/lib/ai-monitor/events.json. История хранится отдельно в JSONL.
* Под тем же пользователем используйте `doctor`, `status`, `anomaly status`. Doctor при включённом Core отправляет настоящий heartbeat. Поле stale характеризует возраст снимка. Состояние процесса проверяйте через OpenRC.
* Для сброса остановите службу, выполните `su -s /bin/sh ai-monitor -c 'ai-monitor-agent anomaly reset'`, затем запустите службу. Запись защищена файловой блокировкой.

## Подключение Core

Установите уникальный токен в /etc/ai-monitor/token с владельцем root:ai-monitor и правами 0640. Не передавайте секрет в аргументах. В секции core задайте enabled = true и url с HTTPS без пути API. Для внутреннего CA добавьте ca_der с путём к корневому сертификату DER. Запустите doctor и проверьте connected после перезапуска.

## Устройство и границы

Один Cargo Workspace с библиотекой и CLI. [Архитектура](docs/ARCHITECTURE.md) · [метрики](docs/METRICS.md) · [правила](docs/RULES.md) · [плагины](docs/PLUGINS.md) · [протокол](docs/PROTOCOL.md) · [защита](docs/SECURITY.md) · [замеры](docs/BENCHMARKS.md) · [планы](docs/ROADMAP.md).

Версия для испытаний. Видимость зависит от прав, файловых журналов и пространства имён Linux. Отсутствие событий не гарантирует безопасность. Нет прямого потока /dev/kmsg и реального опроса Dell PERC. Проверка в контейнере не заменяет длительного прогона на VM.
