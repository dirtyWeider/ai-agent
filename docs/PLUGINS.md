# Плагины

Из корня архива после установки от root

```sh
install -m 755 plugins/examples/dell-perc /usr/local/lib/ai-monitor/plugins/
install -m 644 plugins/examples/perc.json /usr/local/lib/ai-monitor/plugins/
install -m 644 plugins/examples/dell-perc.toml /etc/ai-monitor/plugins/
ai-monitor-agent plugin list
su -s /bin/sh ai-monitor -c 'ai-monitor-agent plugin test dell-perc'
ai-monitor-agent plugin enable dell-perc
ai-monitor-agent plugin disable dell-perc
```

Демонстрация выдаёт синтетическое предупреждение, perccli не запускается. Для своего сборщика скопируйте манифест, задайте уникальное имя по имени файла без .toml, version, enabled, interval и timeout (1–60 с). Укажите абсолютный канонический command и массив строк args. Используйте [metrics] для описания каждого имени с префиксом имени плагина и точкой. Допустимы собственные блоки [[rule]] с уникальными id.

На stdout выведите один JSON-массив, пример в plugins/examples/perc.json. Поля source и timestamp заменяются агентом. Добавьте analyze=true для включения в анализ. До 128 метрик и 12 меток на метрику. На stdout и stderr по 64 КиБ. Одновременно выполняется один плагин. При таймауте завершается группа процессов. При нескольких командах интервал может увеличиться. Изменение enabled атомарно заменяет TOML с переформатированием, комментарии теряются.
