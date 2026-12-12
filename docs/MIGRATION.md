# Обновление Alpine с v0.1

Скачайте архив нужной архитектуры и SHA256SUMS из одного запуска Actions. Распакуйте ZIP артефактов. В отдельном каталоге проверьте хеш tar.gz. Остановите службу и сохраните резервную копию с правами и ACL подходящим для вашей VM средством. Пример для root с BusyBox (tar может не сохранить ACL)

```sh
set -e
umask 077
grep 'x86_64-musl.tar.gz$' SHA256SUMS | sha256sum -c -
tar xzf ai-monitor-agent-linux-x86_64-musl.tar.gz
sha256sum -c SHA256SUMS
./ai-monitor-agent --help
rc-service ai-monitor-agent stop
backup=$(mktemp -d /root/ai-monitor-backup.XXXXXX)
echo "$backup"
tar -czf "$backup/v01.tgz" -C / etc/ai-monitor etc/init.d/ai-monitor-agent etc/conf.d/ai-monitor-agent var/lib/ai-monitor usr/local/bin/ai-monitor-agent
sh scripts/install.sh
ai-monitor-agent config validate
ai-monitor-agent rules validate
su -s /bin/sh ai-monitor -c 'ai-monitor-agent doctor'
rc-service ai-monitor-agent start
sleep 6
ai-monitor-agent status --json
ai-monitor-agent anomaly status
ai-monitor-agent incidents --active
```

Установщик сохраняет TOML и conf.d, обновляет init.d и бинарник. Сверьте локальные изменения скрипта службы с копией. Старый TOML получает новые значения через defaults. Восстановите rules и learning_period_days, если временно меняли их для испытаний. Сравните ID до и после. Старый state.json копируется в state.v01. Новый формат записывается после первого такта. Старые статистические окна и позиции журналов читаются, леса начинают с пустого окна. Последний пакет событий импортируется при отсутствии нового журнала. Повреждённый JSON перемещается в state.corrupt с диагностикой. Модели при этом начинают заново. При откате остановите службу, сохраните новые данные отдельно и восстановите согласованный набор бинарника, конфигурации и состояния из копии. Не смешивайте состояния двух версий.
