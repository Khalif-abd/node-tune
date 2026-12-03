# node-tune

Подбирает сетевые настройки Linux под VPN-ноду (Xray / Remnawave) по железу конкретного сервера: ядра, RAM, сетевая карта, очереди.

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/Khalif-abd/node-tune/main/install.sh)
```

```bash
sudo node-tune            # меню
node-tune check           # посмотреть сервер, ничего не меняет
node-tune check --why     # то же, со ссылками на источники по каждому пункту
node-tune check --time 120  # смотреть на нагрузку 120 с вместо 15
sudo node-tune apply      # применить — спросит, что именно
sudo node-tune apply -y   # без вопросов всё, кроме пунктов ⚡ (с --risky — и их)
sudo node-tune rollback   # вернуть как было до последнего apply
sudo node-tune update     # обновить сам скрипт
sudo node-tune uninstall  # удалить; спросит, вернуть ли настройки как были
```

## Правила

- Без `apply` ничего не меняет. Перед изменениями всегда спрашивает; по Enter — «нет».
- Пункты ⚡ (буфер и число очередей карты) на 1–2 с обрывают связь на порту. Они подтверждаются отдельно, в `-y` без `--risky` не входят. В bond порты меняются по одному с ожиданием подъёма; не поднялся за 30 с — значение возвращается.
- Проблемой считается то, что происходит сейчас (замер 15 с, дольше — `--time N`), а не счётчики с загрузки. Проверять лучше в час пик.
- Никогда не понижает то, что уже поднято.
- Значения считаются от ресурсов (доля RAM, число ядер, очереди карты), а не «максимум везде»: на маленькой VPS огромные буферы и conntrack съедают память ядра, и OOM убивает Xray.
- Каждый sysctl проверяется чтением обратно; не принялся — откатывается и помечается ❌.
- Если что-то не удалось проверить (нет `tc`/`ethtool`, карта не найдена, контейнер) — так и пишет, а не ставит ✅.
- Пишет только свои файлы. iptables/nftables, Docker и конфиг Xray не трогает — по ним выдаёт советы.
- Перед `apply` сохраняет текущие значения в `/var/lib/node-tune/backup-*`; `rollback` показывает, что вернёт, возвращает последний apply и сообщает, если что-то не вернулось.

## Что смотрит

| Что | Как считает | Источник |
|---|---|---|
| BBR + fq | BBR, очередь fq (на многоочередной карте — mq с fq внутри) | [tc-fq(8)](https://man7.org/linux/man-pages/man8/tc-fq.8.html), [tcp_bbr.c](https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp_bbr.c) |
| Буферы TCP на соединение | 16 МБ при RAM < 4 ГБ, иначе 32 МБ | [ip-sysctl](https://docs.kernel.org/networking/ip-sysctl.html), [Cloudflare](https://blog.cloudflare.com/unbounded-memory-usage-by-tcp-for-receive-buffers-and-how-we-fixed-it/) |
| Память всех TCP (`tcp_mem`) | 1/4 RAM при RAM ≥ 8 ГБ; при меньшей — 1/8 и только если памяти реально не хватает (занято ≥ 70% или ядро урезает/рвёт соединения). Показывает, сколько занято сейчас | там же |
| Брошенные соединения (`tcp_max_orphans`) | ×2, если занято ≥ 50% лимита — у них общий счётчик обрывов с TCP-памятью | [ip-sysctl](https://docs.kernel.org/networking/ip-sysctl.html), [tcp.c](https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp.c) |
| MTU, паузы, неотправленное | `tcp_mtu_probing=1`, `tcp_base_mss=1024`, `slow_start_after_idle=0`, `notsent_lowat=128K` | [Cloudflare PMTU](https://blog.cloudflare.com/path-mtu-discovery-in-practice/), [Cloudflare TCP](https://blog.cloudflare.com/optimizing-tcp-for-high-throughput-and-low-latency/) |
| Очередь подключений | `somaxconn` 16 384; 65 535 — только если очередь переполняется сейчас | [Cloudflare SYN](https://blog.cloudflare.com/syn-packet-handling-in-the-wild/), [Go](https://raw.githubusercontent.com/golang/go/master/src/net/sock_linux.go) |
| Порты для исходящих | 10000–65535, если UDP-сессии занимают ≥ 30% диапазона; слушающие порты резервируются | [Cloudflare ports](https://blog.cloudflare.com/how-to-stop-running-out-of-ephemeral-ports-and-start-to-love-long-lived-connections/) |
| conntrack | до 5% RAM (2% при < 4 ГБ), хэш-таблица того же размера, таймаут 2 ч 4 мин | [nf_conntrack-sysctl](https://docs.kernel.org/networking/nf_conntrack-sysctl.html), [RFC 5382](https://www.rfc-editor.org/rfc/rfc5382.html) |
| Сетевая карта | очереди = min(максимум карты, ядра); буфер приёма 4096 — при потерях от 0,01% пакетов или 10 пак/с, подтверждённых вторым замером; RPS/RFS — при 1–2 очередях и ядре, занятом сетью на ≥ 20% | [scaling](https://docs.kernel.org/networking/scaling.html), [Intel](https://edc.intel.com/content/www/us/en/design/products/ethernet/appnote-perf-tuning-guide-700-series-linux) |
| Bond | показывает, сколько отправляет каждый порт; если всё идёт через один — совет про `xmit_hash_policy` (сам не меняет) | [bonding](https://docs.kernel.org/networking/bonding.html) |
| Нагрузка | steal, softirq по ядрам, сколько ядер реально принимают сеть, потери в softnet и conntrack, TCPMemoryPressures, ListenOverflows, OOM | — |

Советы без автоприменения: лимит файлов у Xray (сравнивается с числом открытых), ротация логов Docker, keepalive на inbound Xray (проверяется по живым соединениям), bond, следы старого node-diagnostic.

Разбор старого `node-diagnostic.sh`, из которого выросли эти решения: [docs/review-node-diagnostic.md](docs/review-node-diagnostic.md). Ревью версии 0.1.8, по которому сделана 0.1.9: [docs/review-node-tune-0.1.8.md](docs/review-node-tune-0.1.8.md).

## Файлы на сервере

| Файл | Зачем |
|---|---|
| `/etc/sysctl.d/99-zz-node-tune.conf` | sysctl (имя читается последним среди `99-*`) |
| `/etc/modules-load.d/node-tune.conf` | загрузка `tcp_bbr`, `nf_conntrack` до применения sysctl |
| `/etc/modprobe.d/node-tune.conf` | размер хэш-таблицы conntrack |
| `/etc/node-tune/boot.d/*.sh` + `node-tune.service` | очереди и буфер карты, fq, RPS — то, чего нет в sysctl; при загрузке ждёт появления карты |
| `/var/lib/node-tune/backup-*` | старые значения для отката |
