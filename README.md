# node-tune

Подбирает сетевые настройки Linux под VPN-ноду (Xray / Remnawave) по железу конкретного сервера: ядра, RAM, сетевая карта, очереди.

```bash
sudo bash <(curl -fsSL https://raw.githubusercontent.com/Khalif-abd/node-tune/main/install.sh)
```

```bash
sudo node-tune            # меню
node-tune check           # посмотреть сервер, ничего не меняет
sudo node-tune apply      # применить — спросит, что именно
sudo node-tune rollback   # вернуть как было до последнего apply
sudo node-tune update     # обновить сам скрипт
sudo node-tune uninstall  # удалить; спросит, вернуть ли настройки как были
```

## Правила

- Без `apply` ничего не меняет.
- Никогда не понижает то, что уже поднято.
- Значения считаются от ресурсов (доля RAM, число ядер, очереди карты), а не «максимум везде»: на маленькой VPS огромные буферы и conntrack съедают память ядра, и OOM убивает Xray.
- Каждое изменение проверяется чтением обратно; не принялось — откатывается и помечается ❌.
- Пишет только свои файлы. iptables/nftables, Docker и конфиг Xray не трогает — по ним выдаёт советы.
- Перед `apply` сохраняет текущие значения в `/var/lib/node-tune/backup-*`; `rollback` возвращает последний.

## Что смотрит

| Что | Как считает | Источник |
|---|---|---|
| BBR + fq | BBR, очередь fq (на многоочередной карте — mq с fq внутри) | [tc-fq(8)](https://man7.org/linux/man-pages/man8/tc-fq.8.html), [tcp_bbr.c](https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp_bbr.c) |
| Буферы TCP на соединение | 16 МБ при RAM < 4 ГБ, иначе 32 МБ | [ip-sysctl](https://docs.kernel.org/networking/ip-sysctl.html), [Cloudflare](https://blog.cloudflare.com/unbounded-memory-usage-by-tcp-for-receive-buffers-and-how-we-fixed-it/) |
| Память всех TCP (`tcp_mem`) | 1/8 RAM при RAM < 8 ГБ, иначе 1/4 | там же |
| MTU, паузы, неотправленное | `tcp_mtu_probing=1`, `tcp_base_mss=1024`, `slow_start_after_idle=0`, `notsent_lowat=128K` | [Cloudflare PMTU](https://blog.cloudflare.com/path-mtu-discovery-in-practice/), [Cloudflare TCP](https://blog.cloudflare.com/optimizing-tcp-for-high-throughput-and-low-latency/) |
| Очередь подключений | `somaxconn` 16 384 / 65 535 | [Cloudflare SYN](https://blog.cloudflare.com/syn-packet-handling-in-the-wild/), [Go](https://raw.githubusercontent.com/golang/go/master/src/net/sock_linux.go) |
| Порты для исходящих | 10000–65535, слушающие порты резервируются | [Cloudflare ports](https://blog.cloudflare.com/how-to-stop-running-out-of-ephemeral-ports-and-start-to-love-long-lived-connections/) |
| conntrack | до 5% RAM (2% при < 4 ГБ), хэш-таблица того же размера, таймаут 2 ч 4 мин | [nf_conntrack-sysctl](https://docs.kernel.org/networking/nf_conntrack-sysctl.html), [RFC 5382](https://www.rfc-editor.org/rfc/rfc5382.html) |
| Сетевая карта | очереди = min(максимум карты, ядра); RPS/RFS, если очередей в 2+ раза меньше ядер | [scaling](https://docs.kernel.org/networking/scaling.html) |
| Нагрузка | steal, softirq по ядрам, сколько ядер реально принимают сеть, потери в softnet, TCPMemoryPressures, ListenOverflows | — |

Советы без автоприменения: лимит файлов у Xray, ротация логов Docker, keepalive на inbound Xray, следы старого node-diagnostic.

Разбор старого `node-diagnostic.sh`, из которого выросли эти решения: [docs/review-node-diagnostic.md](docs/review-node-diagnostic.md).

## Файлы на сервере

| Файл | Зачем |
|---|---|
| `/etc/sysctl.d/99-zz-node-tune.conf` | sysctl (имя читается последним среди `99-*`) |
| `/etc/modules-load.d/node-tune.conf` | загрузка `tcp_bbr`, `nf_conntrack` до применения sysctl |
| `/etc/modprobe.d/node-tune.conf` | размер хэш-таблицы conntrack |
| `/etc/node-tune/boot.d/*.sh` + `node-tune.service` | очереди карты, fq, RPS — то, чего нет в sysctl |
| `/var/lib/node-tune/backup-*` | старые значения для отката |
