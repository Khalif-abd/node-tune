# Ревью `node-diagnostic.sh` v3.4 (VPN-нода: Xray/Reality, remnanode, host network)

Файл: `node-diagnostic.sh` v3.4 (2028 строк). Скрипт не запускался, только чтение.
Все URL ниже открывались при подготовке ревью (кроме помеченных «не проверено»). Где источника нет — прямо написано «источник не найден, это мнение».

Ключевой контекст, который определяет почти все вердикты: **Xray — это L7-прокси, он терминирует TCP**. Нода не маршрутизирует пакеты пользователей, а держит две независимые TCP-сессии: «клиент ↔ нода» (дальний, плохой, мобильный линк, RTT 30–150 мс) и «нода ↔ сайт» (короткий, чистый линк в ДЦ). Весь трафик ноды — локально сгенерированный. Отсюда: FORWARD-правила и «роутерные» qdisc почти не при чём, а важны send-буфер/CC на стороне клиента, память TCP и лимиты сокетов.

---

## 0. Главные выводы (TL;DR)

1. **BBR — оставить. `cake` → заменить на `fq`.** Для локально генерируемого трафика `fq` — штатная пара к BBR; `cake` без `bandwidth` шейпером не является и на VPS ничего не лечит.
2. **64 МБ буферы — опасно на маленьких VPS** (tcp_mem ≈ 6–9 % RAM на все сокеты). Рекомендация 16 МБ (32 МБ при RAM ≥ 4 ГБ) + обязательная диагностика `tcp_mem`/`TCPMemoryPressures`.
3. **В строке 381 баг парсинга: «softirq» на самом деле `%steal`.** Рекомендация RPS выдаётся по steal гипервизора.
4. **Фикс «bufferbloat → cake» логически неверен**: тест нагружает входящее направление, qdisc действует только на исходящее; плюс `default_qdisc` не меняет уже существующий qdisc без ребута.
5. **MSS clamp в текущем виде бесполезен для Xray и опасен в persist-части** (`iptables-save > rules.v4` сохраняет динамические цепочки Docker; откат `-F` сносит чужие правила).
6. **`nf_conntrack_max=524288` пишется безусловно**: может понизить уже поднятое значение, не применится после ребута, не трогает buckets и таймауты.
7. **Любая находка с тегом `tcp` применяет весь пакет** (BBR+cake+64МБ+conntrack). На стоковой Ubuntu `tcp_mtu_probing=0` и `slow_start_after_idle=1` → пакет предлагается всегда.
8. Диагностическая часть содержит много ложных причинно-следственных выводов (1 потерянный ICMP из 10 → «битый пиринг, меняй хостинг»; потери на промежуточном хопе mtr; «Google троттлит ASN» по скорости Cachefly).
9. Вердикт: **как эталон не годится**. Диагностическую «обвязку» (прогресс, сводка, лог) можно переиспользовать, блок фиксов и пороги — переписать.

---

## 1. Тюнинг, который применяет скрипт

### 1.1 sysctl-блок (строки 1440–1461)

| Параметр | Сейчас в скрипте | Вердикт | Рекомендуемое | Почему | Источник |
|---|---|---|---|---|---|
| `net.ipv4.tcp_congestion_control` | `bbr` (стр. 1444) | **KEEP** | `bbr` | Клиентский линк — мобильный/с потерями; BBR строит модель по задержке/пропускной способности, а не по потерям. Важно: на ядрах mainline это BBRv1 (агрессивен к CUBIC, больше ретрансмитов на мелких буферах) — это осознанная плата. Настройка действует на новые соединения; `sockopt.tcpcongestion` в Xray при этом не нужен («When unset, the operating-system default is used»). | https://blog.cloudflare.com/http-2-prioritization-with-nginx/ ; https://xtls.github.io/en/config/transports/sockopt.html ; https://github.com/google/bbr |
| `net.core.default_qdisc` | `cake` (стр. 1443) | **CHANGE** | `fq` | (а) `tc-fq(8)`: «FQ … meant to be mostly used for locally generated traffic» — ровно случай прокси. (б) Комментарий в `tcp_bbr.c`: BBR «might be used with the fq qdisc … with pacing enabled, otherwise TCP stack falls back to an internal pacing using one high resolution timer per TCP socket and may use more resources» — с cake/fq_codel pacing работает (с ядра 4.13 есть внутренний), но по hrtimer на каждый сокет; при тысячах сокетов это лишний CPU. (в) `tc-cake(8)`: дефолт — `unlimited` («No limit on the bandwidth»), и «Most people will only need to set the bandwidth parameter to get useful results» — без `bandwidth` cake не шейпит, а очередь на VPS стоит не в нашем qdisc, а у гипервизора/аплинка; при этом cake по умолчанию режет GSO («CAKE defaults to splitting GSO packets»), что стоит CPU на больших скоростях. (г) Cloudflare в проде ставит `default_qdisc = fq` вместе с BBR. | https://man7.org/linux/man-pages/man8/tc-fq.8.html ; https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp_bbr.c ; https://man7.org/linux/man-pages/man8/tc-cake.8.html ; https://blog.cloudflare.com/http-2-prioritization-with-nginx/ ; https://lwn.net/Articles/617058/ (fq для хостов, fq_codel для роутеров; материал 2014 г.) |
| ↳ способ применения | только sysctl | **CHANGE** | sysctl **+** `tc qdisc replace dev $IFACE root fq` (для multiqueue — `mq` + перезаход листьев) либо ребут; проверять `tc -s qdisc show dev $IFACE`, а не sysctl | `default_qdisc` — это дисциплина «по умолчанию для сетевых устройств», т.е. применяется при создании qdisc; на уже поднятом интерфейсе ничего не меняется. Скрипт после фикса читает sysctl (стр. 542) и рапортует «ok», хотя на интерфейсе всё ещё старый qdisc. | https://docs.kernel.org/admin-guide/sysctl/net.html (определение default_qdisc); вывод про «только при создании» — известное поведение, отдельной цитаты в доке не нашёл |
| ↳ наличие модуля | не проверяется | **BUG** | перед записью: `modprobe sch_fq` / `tcp_bbr`, проверить rc | На Ubuntu `linux-image-kvm` модулей `tcp_bbr`, `sch_cake`, `sch_fq_codel` может не быть вовсе, на `linux-virtual` `sch_cake` лежит в `linux-modules-extra`. Тогда `sysctl --system` вернёт ошибку по этому ключу. | https://bugs.launchpad.net/bugs/1916869 ; https://bugs.launchpad.net/cloud-images/+bug/1993814 |
| `net.ipv4.tcp_mtu_probing` | `1` | **KEEP** | `1` (+ `tcp_base_mss=1024`, если на ядре меньше) | «1 — Disabled by default, enabled when an ICMP black hole detected». Безопасный режим: срабатывает только при обнаруженной чёрной дыре. Cloudflare рекомендует ровно `tcp_mtu_probing=1` + `tcp_base_mss=1024`. Это реальный фикс PMTU-blackhole для направления нода→клиент (в отличие от MSS clamp, см. 1.2). | https://docs.kernel.org/networking/ip-sysctl.html ; https://blog.cloudflare.com/path-mtu-discovery-in-practice/ |
| `net.ipv4.tcp_slow_start_after_idle` | `0` | **KEEP** | `0` | Дефолт 1 = RFC 2861: «time out the congestion window after an idle period». Проксируемые соединения живут долго и передают пачками (чанки видео) — сброс cwnd после паузы вреден. Оговорка: при BBR эффект меньше, т.к. BBR сам пересчитывает cwnd из модели (это моё мнение, источник не найден). | https://docs.kernel.org/networking/ip-sysctl.html |
| `net.ipv4.tcp_notsent_lowat` | `131072` | **KEEP** | `131072` | Дефолт UINT_MAX (без ограничения). Лимит на «ещё не отправленные» байты в очереди записи сокета: Xray (Go, epoll) не сможет залить в ядро больше ~128 КБ неотправленного на сокет → меньше памяти ядра на медленных клиентах и меньше задержка. Cloudflare использует 131072 в high-throughput профиле; 16384 — для HTTP/2-приоритизации (нам не нужно, это больше syscalls). | https://docs.kernel.org/networking/ip-sysctl.html ; https://blog.cloudflare.com/optimizing-tcp-for-high-throughput-and-low-latency/ ; https://blog.cloudflare.com/http-2-prioritization-with-nginx/ |
| `net.ipv4.tcp_fastopen` | `3` | **REMOVE** (no-op) | не трогать (дефолт `1`) | Бит 0x2 лишь *разрешает* серверный TFO; чтобы слушатель реально принимал TFO, нужен `TCP_FASTOPEN` на сокете либо бит 0x400. В Xray это `sockopt.tcpFastOpen`: «When the field is absent or 0, the system default is used» — т.е. без явного включения в инбаунде sysctl=3 ничего не даёт. Включать TFO в Reality-инбаунде не рекомендую: клиент тоже должен слать TFO, а данные в SYN — заметный признак и часто режутся middlebox'ами (последнее — мнение, источник не найден). | https://docs.kernel.org/networking/ip-sysctl.html ; https://xtls.github.io/en/config/transports/sockopt.html |
| `net.ipv4.tcp_wmem` | `4096 65536 67108864` | **CHANGE** | `4096 16384 16777216` (RAM ≥ 4 ГБ: max `33554432`) | Это главный буфер для направления «нода → клиент» (скачивание). Дефолтный max — 4 МБ (`max_wshare = min(4MB, limit)`), на RTT 100 мс это ограничивает один поток примерно сотней-двумя Мбит/с, поэтому поднимать **надо**. Но 64 МБ избыточно: BDP для 500 Мбит/с × 100 мс = 6,25 МБ; 16 МБ хватает с запасом. Средний элемент (initial) менять с 16K на 64K незачем. | https://docs.kernel.org/networking/ip-sysctl.html ; https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp.c (`tcp_init`) ; методика расчёта от BDP — https://blog.cloudflare.com/optimizing-tcp-for-high-throughput-and-low-latency/ |
| `net.ipv4.tcp_rmem` | `4096 87380 67108864` | **CHANGE** | `4096 131072 16777216` | Приёмный буфер важен для «сайт → нода» (RTT единицы мс, большой буфер не нужен) и для аплоада клиента (обычно медленный). Современный дефолт уже `131072` initial и до 32 МБ max (`max_rshare = min(32MB, limit)`); `87380` — значение из старых ядер. При медленном читателе очередь приёма растёт до `tcp_rmem[2]` («watch your receive queue grow unbounded until it hits net.ipv4.tcp_rmem max») — с 64 МБ это прямой путь в memory pressure. | https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp.c ; https://blog.cloudflare.com/unbounded-memory-usage-by-tcp-for-receive-buffers-and-how-we-fixed-it/ |
| ↳ **`net.ipv4.tcp_mem`** | **не проверяется и не выставляется** | **ДОБАВИТЬ проверку** | не менять вслепую; диагностировать: `cat /proc/net/sockstat` (TCP mem, в страницах) против `tcp_mem`, `nstat -az TcpExtTCPMemoryPressures TcpExtTCPAbortOnMemory TcpExtPruneCalled`, `dmesg \| grep "out of memory"` | `tcp_mem` — общий лимит памяти **всех** TCP-сокетов, считается при загрузке: pressure = 1/16 RAM (6,25 %), max ≈ 9,37 %. На VPS 2 ГБ: pressure ≈ 128 МБ, max ≈ 192 МБ; на 1 ГБ — 64/96 МБ. При max-буфере 64 МБ два-три «жирных» сокета загоняют всю ноду в pressure, после чего «the kernel imposes memory use constraints on all TCP sessions, not just the ones causing the problem» (collapse, prune, дропы). Поэтому потолок на сокет должен быть согласован с RAM: 16 МБ. Поднимать `tcp_mem` допустимо только на нодах с запасом RAM и после того, как зафиксирован рост `TCPMemoryPressures`. | https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp.c (`tcp_init_mem`) ; https://docs.kernel.org/networking/ip-sysctl.html ; https://blog.cloudflare.com/unbounded-memory-usage-by-tcp-for-receive-buffers-and-how-we-fixed-it/ |
| `net.core.rmem_max` / `wmem_max` | `67108864` | **CHANGE** | `16777216` (или не трогать, дефолт 4 МБ) | Это потолок для `SO_RCVBUF/SO_SNDBUF` и буферов не-TCP. На TCP-автотюнинг влияет `tcp_rmem/tcp_wmem`, а не эти ключи (в доке: tcp_wmem max «does not override net.core.wmem_max» — это два независимых лимита). Смысл поднимать — только для UDP-сокетов (QUIC пользователей через freedom). Проверка скрипта «rmem_max < 16M → мелкое TCP-окно режет скорость» (стр. 591, 602) неверна по существу. | https://docs.kernel.org/networking/ip-sysctl.html ; https://docs.kernel.org/admin-guide/sysctl/net.html |
| `net.core.netdev_max_backlog` | `16384` | **KEEP (низкий приоритет)** | `16384`, но только при росте 2-й колонки `/proc/net/softnet_stat` | Это длина per-CPU входной очереди («queued on the INPUT side, when the interface receives packets faster than kernel can process them»). Она используется при RPS и для не-NAPI путей; для virtio_net (NAPI) без RPS пакеты через неё не идут. Диагностировать надо по `softnet_stat` (dropped / time_squeeze), а не по значению sysctl. Вреда от 16384 нет. | https://docs.kernel.org/admin-guide/sysctl/net.html ; https://blog.packagecloud.io/monitoring-tuning-linux-networking-stack-receiving-data/ |
| `net.core.somaxconn` | `8192` | **KEEP** | `8192`–`16384`; после изменения нужен **рестарт Xray** | Go читает `/proc/sys/net/core/somaxconn` в момент `listen()` и использует как backlog (`maxListenerBacklog`), т.е. для Xray это реальный размер accept-очереди. Дефолт 4096 (с 5.4; раньше 128). Cloudflare: «On our servers we set it to 16k». Значение подхватывается только при новом `listen()` — скрипт об этом не говорит. Реальная нужда определяется счётчиками `TcpExtListenOverflows`/`ListenDrops` — их и надо проверять. | https://raw.githubusercontent.com/golang/go/master/src/net/sock_linux.go ; https://docs.kernel.org/networking/ip-sysctl.html ; https://blog.cloudflare.com/syn-packet-handling-in-the-wild/ |
| `net.ipv4.tcp_max_syn_backlog` | `8192` | **KEEP (почти no-op)** | `8192` | По Cloudflare: «This SYN Queue cap used to be configured by the net.ipv4.tcp_max_syn_backlog toggle, but this isn't the case anymore … net.core.somaxconn caps both queue sizes». При включённых syncookies (дефолт 1, «Default is good, don't change it») переполнение SYN-очереди не роняет соединения. Безвредно. | https://blog.cloudflare.com/syn-packet-handling-in-the-wild/ |
| `net.netfilter.nf_conntrack_max` | `524288` безусловно (стр. 1460) | **CHANGE** | `max(текущее, целевое)`; целевое от RAM: 262144 при ≤ 2 ГБ, 524288 при ≥ 4 ГБ; **вместе с** `nf_conntrack_buckets` = max (1:1) и загрузкой модуля через `modules-load.d` | (1) Перезапись может **понизить** значение (если было 1M). (2) Если модуль не загружен — `sysctl --system` падает на ключе. (3) После ребута не применится: systemd-sysctl «will not configure such parameters if they become available after it has run»; нужен `modules-load.d` или udev-правило. (4) На ядрах ≥ 5.15 `nf_conntrack_max` по умолчанию = `nf_conntrack_buckets`; подняв только max, удлиняем цепочки в хеше. (5) Память: порядка 0,3 КБ на запись (старые оценки 192–352 байта; точное — `grep nf_conntrack /proc/slabinfo`) → 524288 записей ≈ 150–170 МБ в пределе, на VPS 1 ГБ это много. | https://docs.kernel.org/networking/nf_conntrack-sysctl.html ; https://man7.org/linux/man-pages/man5/sysctl.d.5.html ; https://lore.kernel.org/all/4D3EB7F0.5020702@conversis.de/T/ (размер записи, старые ядра) |

### 1.2 Не-sysctl фиксы

| Параметр | Сейчас в скрипте | Вердикт | Рекомендуемое | Почему | Источник |
|---|---|---|---|---|---|
| MSS clamp (стр. 1469–1494) | `iptables -t mangle -A FORWARD/OUTPUT … -j TCPMSS --clamp-mss-to-pmtu` + persist | **REMOVE** (в нынешнем виде) | Основной фикс — `tcp_mtu_probing=1`. Если PMTU реально < 1500 из-за underlay провайдера: понизить MTU интерфейса до измеренного, либо `--set-mss <pmtu-40>` точечно на `--sport 443`/`--dport 443`, либо `sockopt.tcpMaxSeg` в инбаунде | (а) `FORWARD` для Xray бессмысленен: нода не форвардит, TCP терминируется локально; пример из man — именно для firewall/router («everything works fine from your Linux firewall/router, but…»). (б) `--clamp-mss-to-pmtu` ставит MSS = path_MTU−40 по маршруту — для локальных сокетов ядро и так анонсирует MSS из MTU маршрута, т.е. правило обычно ничего не меняет. (в) MSS в нашем SYN/SYN-ACK ограничивает то, что **шлют нам**; основной объём (нода→клиент) он не лечит — его лечит mtu_probing. (г) Только IPv4. (д) Persist-часть опасна — см. раздел 3. | https://man7.org/linux/man-pages/man8/iptables-extensions.8.html (TCPMSS) ; https://xtls.github.io/en/config/transports/sockopt.html (tcpMaxSeg) ; пункты (б),(в) — моё прочтение механизма, отдельной цитаты нет |
| RPS (стр. 1496–1535) | маска «все CPU» на все `rx-*`, unit `vpn-rps.service`; триггер — «softirq > 15 %» | **CHANGE** | Порядок: 1) `ethtool -l` → если combined < vCPU и max позволяет — `ethtool -L $IFACE combined N`; 2) если очередей ≥ vCPU — RPS **не включать**; 3) RPS только при 1 очереди (или очередей < vCPU) **и** подтверждённом перекосе (один CPU с высоким `%soft`, остальные простаивают); при nproc=1 не включать вообще | Док ядра: при multi-queue, где очередь на каждый CPU, «RPS is probably redundant and unnecessary»; RPS полезен для single-queue, и при высокой частоте прерываний стоит исключить прерываемый CPU из маски. RPS не бесплатен (IPI, межпроцессорная пересылка). Триггер сломан (стр. 381 читает `%steal`, см. раздел 3). Unit-файл жёстко вшивает имя интерфейса и маску; backup не делается. | https://docs.kernel.org/networking/scaling.html ; https://blog.packagecloud.io/monitoring-tuning-linux-networking-stack-receiving-data/ |
| Ring buffers (стр. 1537–1575) | `ethtool -G rx MAX tx MAX`, unit `vpn-ring.service`; триггер — кумулятивные `RX/TX dropped > 1000` из `ip -s link` | **CHANGE** | Не трогать по умолчанию. Менять только RX и только при **растущих** драйверных счётчиках (`ethtool -S`: `rx_queue_*_drops`, `rx_missed`, `rx_fifo_errors`) за интервал; шагом (×2), а не сразу в максимум; TX не трогать | (а) Счётчик `dropped` в `ip -s link` кумулятивный с загрузки и включает пакеты, отброшенные не из-за кольца; порог «> 1000» на ноде с аптаймом в месяцы срабатывает всегда. (б) «Increasing the size of the RX queue can help prevent network data drops at the NIC» — помогает именно от дропов на NIC, а не «вообще». (в) На virtio_net resize колец появился только в цикле 6.0 и требует поддержки queue_reset на стороне хоста (QEMU ≥ 7.2) — на большинстве VPS команда просто не сработает; на железных драйверах `-G` вызывает кратковременный сброс линка. (г) Большое TX-кольцо увеличивает задержку (мнение, источник не найден). | https://blog.packagecloud.io/monitoring-tuning-linux-networking-stack-receiving-data/ ; https://lore.kernel.org/bpf/20220801063902.129329-41-xuanzhuo@linux.alibaba.com/ (virtio_net rx resize) |
| `vm.swappiness` (стр. 1577–1585) | `10`, **функция нигде не вызывается** (мёртвый код) | **REMOVE или оформить как опцию** | оставить дефолт 60 либо 10 — без разницы для пропускной способности | Док ядра: «The default value is 60 … An optimal value will require experimentation and will also be workload-dependent». Нода почти не делает файлового I/O; swap важен как страховка от OOM, а не как ручка производительности. Значение `10` — фольклор: **источник не найден, это мнение**. | https://docs.kernel.org/admin-guide/sysctl/vm.html |

### 1.3 Пороги диагностики, которые ведут к рекомендациям

| Порог | Сейчас в скрипте | Вердикт | Рекомендуемое | Почему | Источник |
|---|---|---|---|---|---|
| softirq > 15 % → RPS | стр. 381, 401–404 | **CHANGE (баг)** | Брать `%soft` из правильной колонки и **по каждому CPU**: флаг, если у одного CPU `%soft` > ~50 % при простое остальных, и очередей NIC < vCPU. Отдельно показывать `%steal` (> 5–10 % = шумный хост, sysctl не поможет) | В выводе `mpstat` колонки: `%usr %nice %sys %iowait %irq %soft %steal …` → `$8` = %soft, `$9` = **%steal**. Скрипт берёт `$9`. Плюс 1-секундный сэмпл и среднее по всем CPU не показывают перекос. Порог 15 % сам по себе — источник не найден, это мнение. | https://docs.kernel.org/networking/scaling.html ; https://blog.packagecloud.io/monitoring-tuning-linux-networking-stack-receiving-data/ (неравномерный NET_RX как индикатор) |
| CPU idle < 50 % | стр. 396–400 | **CHANGE** | Сэмпл ≥ 10–30 с, per-CPU; текст «Xray упирается в шифрование» убрать — это догадка | 1 секунда — шум. Причина не устанавливается. | мнение |
| Conntrack ≥ 80 % = «новые соединения дропаются», ≥ 50 % warn | стр. 631–637 | **CHANGE** | ≥ 80 % — warn «мало запаса»; «дропается» — только по факту: `conntrack -S` (`drop`, `early_drop`, `insert_failed` > 0) или `dmesg \| grep "table full"`. Рекомендованное значение — относительное (×2), а не константа 524288 | Дропы начинаются при заполнении таблицы, а не при 80 %. На ноде, где max уже 524288, совет «→ 524288» бессмыслен. | https://docs.kernel.org/networking/nf_conntrack-sysctl.html |
| Bufferbloat Δ > 20/50/100 мс → sysctl (cake) | стр. 929–1004, 1604 | **REMOVE связь с фиксом** | Оставить как информационный замер; не вязать к qdisc | Тест грузит **входящее** направление (скачивание с Cachefly), а qdisc управляет только **исходящей** очередью. Реальный bufferbloat пользователя возникает на его последней миле, а не на egress ноды. 10 ICMP-пингов — слишком мало для вывода. | https://man7.org/linux/man-pages/man8/tc-cake.8.html (egress по умолчанию) ; остальное — мнение |
| rmem_max < 16M | стр. 591, 602 | **CHANGE** | Проверять `tcp_wmem[2]`/`tcp_rmem[2]` и `tcp_mem` | См. 1.1: TCP-автотюнинг управляется tcp_*mem. | https://docs.kernel.org/networking/ip-sysctl.html |
| `tcp_mtu_probing=0` → severity 3 | стр. 589, 600 | **CHANGE** | severity 2, только если PMTU-проба показала проблему | На здоровом пути 0 ничего не ломает; критичность завышена и именно она запускает весь пакет sysctl. | https://docs.kernel.org/networking/ip-sysctl.html |
| qdisc ∉ {fq, fq_codel, cake} | стр. 562–568 | **CHANGE** | Читать `tc qdisc show dev $IFACE`; целевое для ноды — `fq` | Проверяется sysctl-дефолт, а не реальный qdisc. | https://man7.org/linux/man-pages/man8/tc-fq.8.html |
| BBR «отсутствует в ядре — обнови ядро» | стр. 552–560 | **CHANGE (баг)** | Сначала `modprobe tcp_bbr`, потом вывод | `tcp_available_congestion_control` показывает только загруженные модули. | https://bugs.launchpad.net/bugs/1916869 (модуль может быть отдельным пакетом) |
| RX/TX drops > 1000 → ring | стр. 466–473 | **CHANGE** | Дельта за интервал и доля от пакетов | Кумулятивный счётчик с загрузки. | https://blog.packagecloud.io/monitoring-tuning-linux-networking-stack-receiving-data/ |
| PMTU < 1500 → MSS clamp + sysctl | стр. 685–726 | **CHANGE** | Сначала убедиться, что цель вообще отвечает на ping обычного размера; пробовать 2–3 цели; фикс — mtu_probing | Если ICMP до 1.1.1.1 фильтруется, бинарный поиск даёт `best=0` → «PMTU=28» → severity 3 и автоприменение MSS clamp. | https://blog.cloudflare.com/path-mtu-discovery-in-practice/ |
| Loss ≥ 5 % → «битый пиринг, смена хостинга» | стр. 745–768, 1936–1941 | **REMOVE вывод** | ≥ 100 пакетов, обычный интервал, несколько целей; вывод о пиринге — только при потерях до конечной точки по TCP | 10 пакетов → шаг 10 %: один потерянный ICMP = severity 3 и баннер «ОСНОВНАЯ ПРИЧИНА». ICMP у Google/CF rate-limit'ится. | мнение (общая практика), источник не искал |
| mtr: худший хоп ≥ 10/30 % | стр. 772–806 | **CHANGE** | Учитывать только потери, сохраняющиеся до последнего хопа | Потери на промежуточном хопе — обычно rate-limit ICMP на роутере, а не потери транзита. | мнение (общая практика) |
| TCP retrans > 2/5 % → «потери на маршруте» | стр. 1066–1104 | **CHANGE** | Информационно; не трактовать как проблему маршрута ноды | Счётчик с загрузки по всем сокетам, в основном это ретрансмиты в сторону мобильных клиентов в РФ — норма для такой ноды. | мнение |
| Speed 1-flow < 200 Мбит/с warn, variance > ×2/×3 → «Google троттлит ASN» | стр. 839–871, 1006–1063 | **CHANGE** | Информационно; вывод про Google по замеру Cachefly убрать | 100 МБ на гигабите скачивается за ~1 с — меряется slow start. Вывод про Google из скорости Cachefly не следует. | мнение |
| UDP/443 `nc -u -z 8.8.8.8 443` | стр. 812–815 | **REMOVE** | Только `curl --http3` | UDP без ответа «успешен» всегда, пока не пришёл ICMP unreachable — тест ничего не доказывает. | мнение |

---

## 2. Чего в скрипте нет, а для ноды с тысячами соединений важно

| Параметр | Сейчас в скрипте | Вердикт | Рекомендуемое | Почему | Источник | Риск |
|---|---|---|---|---|---|---|
| `tcp_mem` + счётчики памяти TCP | нет | ДОБАВИТЬ (диагностика) | см. 1.1 | Главный реальный потолок при больших буферах. | https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp.c | низкий (чтение) |
| Очереди accept: `TcpExtListenOverflows`, `ListenDrops` | в лог пишется grep (стр. 1069), в находки не идёт | ДОБАВИТЬ порог | рост > 0 за интервал → поднять somaxconn и перезапустить Xray | Единственный честный индикатор нехватки backlog. | https://blog.cloudflare.com/syn-packet-handling-in-the-wild/ | низкий |
| `net.ipv4.ip_local_port_range` | нет | ДОБАВИТЬ | `10000 65535` (+ `ip_local_reserved_ports` для своих слушающих портов в этом диапазоне) | Дефолт 32768–60999 (~28 тыс.). Для TCP `connect()` лимит действует на одного получателя, и Xray им редко упирается. Но UDP хуже: «you can't have more than ~28,000 connected UDP sockets, even if they point to multiple destinations» — а каждая UDP-сессия пользователя (QUIC/DNS через freedom) занимает локальный порт. Расширение дёшево. | https://blog.cloudflare.com/how-to-stop-running-out-of-ephemeral-ports-and-start-to-love-long-lived-connections/ ; https://docs.kernel.org/networking/ip-sysctl.html | низкий (следить, чтобы диапазон не накрыл слушающие порты) |
| `net.ipv4.tcp_tw_reuse` | нет | **НЕ добавлять** | оставить дефолт `2` | Док: «It should not be changed without advice/request of technical experts». Влияет только на исходящие `connect()`; у прокси получатели разные, коллизий 4-tuple в TIME-WAIT практически нет. | https://docs.kernel.org/networking/ip-sysctl.html | — |
| `net.ipv4.tcp_fin_timeout` | нет | опционально | `30` (дефолт 60) | Только для осиротевших сокетов в FIN_WAIT_2; выигрыш небольшой. | https://docs.kernel.org/networking/ip-sysctl.html | низкий |
| `net.ipv4.tcp_rfc1337` | нет | **НЕ добавлять** | дефолт `0` | К производительности отношения не имеет; формулировка в доке противоречива, польза для ноды не подтверждена. Источник пользы не найден, это мнение. | https://docs.kernel.org/networking/ip-sysctl.html | — |
| Conntrack: `nf_conntrack_buckets` | нет | ДОБАВИТЬ | = `nf_conntrack_max` (через sysctl в init-netns или `/sys/module/nf_conntrack/parameters/hashsize`) | Дефолт buckets = RAM/16384, max по умолчанию = buckets. Поднимая только max, получаем длинные цепочки. | https://docs.kernel.org/networking/nf_conntrack-sysctl.html | низкий (память: 8–16 байт на бакет) |
| Conntrack: `nf_conntrack_tcp_timeout_established` | нет | ДОБАВИТЬ | `7440` (2 ч 4 мин) вместо 432000 (5 дней) | Дефолт — 5 дней. Записи соединений, чей FIN/RST не прошёл (оборванный мобильный клиент, чужой NAT), висят 5 суток и съедают таблицу. RFC 5382 REQ-5: established idle-timeout «MUST NOT be less than 2 hours 4 minutes» — берём нижнюю границу стандарта. Xray сам закрывает простаивающие соединения через `connIdle` (300 с), так что живых соединений с простоем > 2 ч на ноде нет. | https://docs.kernel.org/networking/nf_conntrack-sysctl.html ; https://www.rfc-editor.org/rfc/rfc5382.html ; https://xtls.github.io/en/config/policy.html | средний: при firewall с `ct state invalid drop`/default-deny и долгих SSH-сессиях без keepalive возможен обрыв простаивающего SSH (лечится `ServerAliveInterval`) |
| Conntrack: счётчики `conntrack -S`, `dmesg "table full"` | нет | ДОБАВИТЬ | — | Факт дропов вместо процента заполнения. | https://docs.kernel.org/networking/nf_conntrack-sysctl.html | низкий |
| Conntrack: NOTRACK для :443 | нет | **только как осознанная опция** | `iptables -t raw -A PREROUTING -p tcp --dport 443 -j CT --notrack` + симметрично `OUTPUT --sport 443`, и явное разрешение UNTRACKED в filter | Механизм: «--notrack Disables connection tracking for this packet», состояние UNTRACKED. Убирает conntrack-lookup и запись на каждое клиентское соединение. Но: conntrack на ноде всё равно загружен из-за NAT-правил Docker; untracked-пакеты не проходят правила `ct state established`; если nginx selfsteal опубликован через docker-bridge (DNAT) — NOTRACK его сломает. Выигрыш в цифрах **не подтверждён источником — это мнение**; сначала измерить долю conntrack в `perf top`. | https://man7.org/linux/man-pages/man8/iptables-extensions.8.html (CT, conntrack UNTRACKED) | **высокий** |
| Keepalive к мёртвым мобильным клиентам | нет | ДОБАВИТЬ (в конфиг Xray, не sysctl) | В Reality-инбаунде: `sockopt.tcpKeepAliveIdle` 60–120, `tcpKeepAliveInterval` 15–30; проверить, что `policy.levels.0.connIdle` не завышен (дефолт 300) | sysctl `tcp_keepalive_*` действуют только на сокеты с включённым SO_KEEPALIVE, а у Xray «For inbound, Keep-Alive is disabled by default». Без keepalive простаивающий мёртвый сокет: «they will remain in that state forever» (спасает только `connIdle`). Менять системные `tcp_keepalive_time` (дефолт 2 ч) без включения keepalive в Xray бесполезно. | https://xtls.github.io/en/config/transports/sockopt.html ; https://xtls.github.io/en/config/policy.html ; https://blog.cloudflare.com/when-tcp-sockets-refuse-to-die/ | низкий–средний (чуть больше трафика на мобильных, меняется сетевой отпечаток) |
| `net.ipv4.tcp_retries2` / `tcpUserTimeout` | нет | опционально | `tcp_retries2 = 8–10` **или** `sockopt.tcpUserTimeout` в инбаунде | При неподтверждённых данных сокет мёртвого клиента живёт до ~924 с («default value of 15 yields a hypothetical timeout of 924.6 seconds»), удерживая send-буфер. Keepalive в этой фазе не работает. | https://docs.kernel.org/networking/ip-sysctl.html ; https://blog.cloudflare.com/when-tcp-sockets-refuse-to-die/ | **средний**: рвёт соединения при коротких провалах связи (метро, лифт) |
| `fs.file-max`, `fs.nr_open` | нет | ДОБАВИТЬ проверку (не запись) | `nr_open ≥ 1048576` (это дефолт), `file-nr` далеко от `file-max`; проверить фактический лимит процесса: `cat /proc/$(pidof xray)/limits` | У Xray уже 1048576 = дефолт `nr_open` («Default value is 1024*1024»). Поднимать выше смысла нет; важно проверять фактический лимит внутри контейнера. | https://docs.kernel.org/admin-guide/sysctl/fs.html | низкий |
| Число очередей NIC (`ethtool -l/-L`) и распределение IRQ | нет | ДОБАВИТЬ | combined = min(max, vCPU); проверить `/proc/interrupts` | Первое, что надо делать перед RPS: «allocate as many queues as there are CPUs». irqbalance на virtio с очередями = vCPU обычно ничего не добавляет (мнение, источник не найден). | https://docs.kernel.org/networking/scaling.html | низкий (`-L` кратко дёргает интерфейс) |
| `%steal`, softnet_stat (`dropped`, `time_squeeze`) | нет | ДОБАВИТЬ | рост time_squeeze → `netdev_budget` 600 | «Increasing the budget … can help reduce this». Steal — признак переподписанного хоста, не лечится настройками. | https://blog.packagecloud.io/monitoring-tuning-linux-networking-stack-receiving-data/ | низкий |
| Логи Docker | нет | ДОБАВИТЬ | `/etc/docker/daemon.json`: `"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}` + пересоздать контейнеры | `max-size`: «Defaults to -1 (unlimited)» — stdout remnanode/nginx растёт до заполнения диска. «Existing containers don't use the new logging configuration automatically». | https://docs.docker.com/engine/logging/drivers/json-file/ | низкий; **daemon.json нельзя перезаписывать, только мержить**; рестарт docker роняет ноду на секунды |
| Лог Xray | проверяется только grep ошибок (стр. 1382) | ДОБАВИТЬ проверку | `log.access = "none"` (или в файл с ротацией), `logLevel = "warning"` | Пустой `access` = «logs are output to stdout» → на каждое соединение строка в json-логе Docker: диск + CPU + iowait. Дефолт уровня — `warning`. В Remnawave это задаётся в конфиг-профиле панели, а не на ноде. | https://xtls.github.io/en/config/log.html | низкий (теряется access-лог — учесть, если он нужен для разбора абуза) |
| `policy.levels.0.bufferSize` Xray | нет | упомянуть | оставить дефолт, держать в уме при нехватке RAM | Внутренний буфер на соединение: на amd64 дефолт 512 КБ, на arm64 — 4 КБ. При тысячах соединений это заметная user-space память. Конкретное меньшее значение — **источник не найден, это мнение**; менять только с замером. | https://xtls.github.io/en/config/policy.html | средний (влияет на скорость) |
| journald | нет | низкий приоритет | `SystemMaxUse=200M` | Имеет смысл только на дисках 10–20 ГБ. URL с цитатой не проверял — **источник не проверен**. | — | низкий |
| `tcp_shrink_window` | нет | опционально, ядро ≥ 6.5/6.6 | `1` при больших `tcp_rmem` | Патч Cloudflare против неограниченного роста приёмной очереди, «merged upstream and will be in kernel version 6.5 and later». | https://blog.cloudflare.com/unbounded-memory-usage-by-tcp-for-receive-buffers-and-how-we-fixed-it/ ; https://docs.kernel.org/networking/ip-sysctl.html | низкий–средний |

---

## 3. Баги и опасное поведение самого скрипта

### Критичные (меняют систему неожиданно или ломают её)

| Стр. | Проблема |
|---|---|
| 209–243, 1726 | `ensure_deps` **всегда** делает `apt-get update` и ставит пакеты (sysstat, mtr, conntrack, jq …) без вопроса — даже с `--dry-run` и `--no-fixes`. «Диагностика» меняет систему до первого вопроса пользователю. |
| 37, 39, 1647–1669 | `-a/--yes` применяет всё без подтверждения, включая `iptables-save` в `rules.v4` и systemd-юниты. `--dry-run` выставляет `APPLY_MODE=all` и при этом всё равно ставит пакеты и гоняет ~1,4 ГБ тестового трафика. |
| 1600–1609 | Маппинг «находка → фикс» негранулярный: любой тег `tcp`/`conntrack`/`bufferbloat`/`pmtu` включает **весь** sysctl-пакет. На стоковой Ubuntu (`mtu_probing=0`, `slow_start_after_idle=1`) пакет предлагается всегда. Нельзя применить «только BBR». |
| 1440 | `cat > /etc/sysctl.d/99-vpn-tuning.conf` — перезапись без бэкапа файла; значения пишутся безусловно, в т.ч. **понижая** уже поднятые (`nf_conntrack_max`, буферы, somaxconn). Нет сравнения «текущее vs целевое». |
| 1462 | `sysctl --system` перечитывает **все** файлы sysctl.d, а не только свой: может откатить значения, выставленные в рантайме другими (классика — `net.ipv4.ip_forward`, который Docker включает на лету, а какой-нибудь hardening-файл держит в 0 → контейнерная сеть ложится). Нужно `sysctl -p "$target"`. |
| 1462–1465 | При ошибке хотя бы одного ключа (нет `sch_cake`, не загружен `nf_conntrack`) печатается «✗ вернул ошибку», но остальные ключи уже применены, фикс записан в журнал как применённый, какие ключи не встали — неизвестно. |
| 1443 | `default_qdisc=cake` не меняет qdisc на живом интерфейсе; повторный прогон читает sysctl (стр. 542) и показывает «ok» — ложное подтверждение. |
| 1460 | `nf_conntrack_max` из sysctl.d не применится после ребута, если модуль грузится позже systemd-sysctl (Docker стартует позже). Настройка «тихо пропадает». (man sysctl.d) |
| 1482–1491 | `netfilter-persistent save` / `iptables-save > /etc/iptables/rules.v4` сохраняет **весь** текущий ruleset: динамические цепочки Docker, ufw, баны fail2ban. При следующей загрузке они восстановятся устаревшими/задвоенными. Прежний `rules.v4` перезаписывается без копии. IPv6 не обрабатывается вообще. |
| 2019 | Инструкция отката `iptables -t mangle -F FORWARD; -F OUTPUT` сносит **все** чужие mangle-правила в этих цепочках и не чистит сохранённый `rules.v4`. Нужно `-D` ровно своего правила. |
| 2018–2021 | Откат неполный: `rm` файла + `sysctl --system` **не возвращает** прежние рантайм-значения (ключ остаётся как был до ребута); unit-файлы не удаляются; `98-swappiness.conf` не упомянут. Снимок `sysctl -a` не пригоден для `sysctl -p` как есть (read-only и устаревшие ключи). Автоматического отката нет. |
| 1418–1431, 2016 | `backup_settings` вызывается только из `fix_sysctl` и `fix_mss_clamp`. Если применены только RPS/ring — бэкапа нет, и блок «Откат фиксов» не печатается вовсе (`BACKUP_DONE=0`). |
| 1554–1573 | `ethtool -G … rx MAX tx MAX` сразу в максимум по обоим направлениям, на железных драйверах — сброс линка (возможен обрыв SSH); закрепляется юнитом с вшитым именем интерфейса. |

### Ошибки парсинга и логики

| Стр. | Проблема |
|---|---|
| **381** | `softirq = $9` из строки `Average: all` — это `%steal`, а не `%soft` (`%soft` = `$8`). Рекомендация RPS выдаётся по steal гипервизора. |
| 14 | `LANG=C.UTF-8` без `export` и без `LC_ALL`: при заданном `LC_ALL`/`LC_NUMERIC` локаль не меняется → десятичные запятые в mpstat/ping → `bc` получает мусор (ошибки глушатся в `|| echo 0`, проверки молча не срабатывают). |
| 378 | 1-секундный сэмпл CPU; порог idle < 50 % на таком окне — шум. |
| 437, 508 | `grep -oP` — нет в busybox/Alpine, хотя скрипт заявляет поддержку `apk` (стр. 227). |
| 463 | `[ "$mtu" -lt 1500 ]` — при пустом `$iface`/`$mtu` (нет default route по IPv4, только v6) — ошибка сравнения; то же стр. 591 при пустом sysctl. |
| 441–444, 466–473 | Кумулятивные счётчики с загрузки сравниваются с абсолютным порогом 1000. |
| 552–560 | «BBR отсутствует в ядре — обнови ядро», когда модуль просто не загружен. |
| 542, 562 | Проверяется sysctl-дефолт qdisc, а не реальный qdisc интерфейса. |
| 591, 602 | `rmem_max` выдаётся за ограничитель TCP-окна. |
| 631–634 | «80 % → соединения дропаются» — неверно; рекомендация константой 524288 независимо от текущего max. |
| 623 | `conntrack -L` + sort на таблице в сотни тысяч записей — тяжёлая операция на боевой ноде; вывод (IP назначения пользователей) пишется в world-readable `/tmp`. |
| 688–713 | PMTU: одна цель (1.1.1.1), нет проверки базовой достижимости → при фильтрации ICMP «PMTU=28», severity 3, автоприменение MSS clamp. |
| 741–768 | 10 пингов с `-i 0.2`: один потерянный пакет = 10 % ≥ 5 % → severity 3 → баннер «ОСНОВНАЯ ПРИЧИНА — битый пиринг … смена хостинга» (стр. 1936–1941). |
| 780–806 | mtr: берётся худший промежуточный хоп, а не потери до цели. |
| 813 | `nc -u -z` для UDP ничего не проверяет. |
| 929–1004 | Bufferbloat меряется на входящем направлении, а «лечится» egress-qdisc. |
| 1058 | «Google троттлит ASN» по разбросу скорости Cachefly. |
| 1077–1103 | Ретрансмиты с загрузки по всем сокетам трактуются как «потери на маршруте» ноды. |
| 1114 | «Google отдаёт PoP по v6 быстрее» — утверждение без оснований. |
| 1376 | Жёстко вшит путь `/usr/local/bin/xray` внутри контейнера (не проверял, совпадает ли с актуальным образом remnanode — **не уверен**). |
| 1382 | В лог в `/tmp` попадают строки docker-логов с `error|timeout|refused` — потенциально с адресами пользователей. |
| 1398–1404 | `eval "$@"` в `run_or_dry` — хрупко, без нужды. |
| 1499–1502 | Маска `(1<<n)-1`: при nproc=1 — RPS «сам на себя» (чистые накладные расходы); при > 63 CPU переполнение, при > 32 нужен формат с запятыми. Для 2–8 vCPU не проявится. |
| 1517–1532 | Юниты перезаписываются; `After=network-online.target` без `Wants=`; имя интерфейса вшито. |
| 1577–1585 | `fix_swappiness` — мёртвый код: в списке FIXES его нет, из `case` (стр. 1700–1705) не вызывается. |
| 1621 | «нода уже настроена оптимально» при отсутствии находок — необоснованное утверждение (половина важного не проверяется). |
| 253–268, 1289, 1307, 1321 | IP ноды уходит на 6 сторонних сервисов (ip-api.com — по **HTTP**), плюс автоматический запрос в Google Search с IP ноды. Для VPN-ноды это лишнее; должно отключаться флагом. |
| 288–292 | Гео-пробы только по Финляндии/Эстонии/Швеции/Латвии/Польше — для нод в DE/NL/RU бесполезно. |
| 839–1063, 1217–1284 | Полный прогон качает порядка 1,4 ГБ (1×100 + 4×100 + 100 + 5×до 100 + ~330 МБ) на боевой ноде с пользователями и, возможно, с тарифицируемым трафиком. |
| 70, 1968 | Лог и сводка в `/tmp` с предсказуемым именем, от root, с правами по umask. |
| 5 | В шапке источник `Case211/node-diagnostic` — при форке стоит обновить. |

---

## 4. Общий вердикт

**Как «эталон» скрипт не годится.** Сильная сторона — UX диагностики (прогресс, сводка, score, лог). Слабые:

- тюнинг — один неделимый пакет «из интернета», применяемый по любому поводу, без сравнения с текущими значениями, без учёта RAM/ядра/числа очередей;
- несколько настроек не делают того, что заявлено (cake без bandwidth и без `tc replace`, TFO без включения в Xray, MSS clamp для локальных сокетов, `rmem_max` для TCP);
- самые важные для прокси-ноды вещи отсутствуют (`tcp_mem`, accept-overflow, conntrack buckets/таймауты/счётчики, keepalive в Xray, логи Docker/Xray, число очередей NIC);
- триггеры фиксов построены на багах (steal вместо softirq) и на причинно-следственных ошибках;
- нет настоящего отката и проверки эффекта.

Рекомендация: **писать новый скрипт**, взяв из старого только каркас вывода. Диагностику внешней сети (Cachefly, сервисы, IP-репутация) вынести в отдельный необязательный режим — к тюнингу она отношения не имеет.

### Структура хорошего скрипта

1. **Режимы раздельно**: `diagnose` (по умолчанию, строго read-only, ничего не ставит), `plan`, `apply`, `verify`, `rollback`. Никакого `apt-get` без явного флага.
2. **Diagnose по фактам, а не по значениям sysctl**: дельты счётчиков за интервал 30–60 с под реальной нагрузкой — `nstat` (ListenOverflows, ListenDrops, TCPMemoryPressures, PruneCalled, TCPAbortOnMemory, RetransSegs), `/proc/net/sockstat` vs `tcp_mem`, `softnet_stat`, `conntrack -S`, `ethtool -S`, per-CPU `%soft`/`%steal`, `tc -s qdisc`, `ss -s`, лимиты процесса Xray, размер логов Docker.
3. **Propose**: таблица «ключ | текущее | целевое | зачем | источник», целевое считается от RAM/vCPU/ядра/числа очередей. Правило «никогда не понижать уже поднятое». Каждый пункт выбирается отдельно.
4. **Apply с бэкапом**: до изменения сохранить *точные прежние значения изменяемых ключей* (не `sysctl -a`), копии перезаписываемых файлов, вывод `tc qdisc show`, `ethtool -g/-l`. Писать один свой файл `/etc/sysctl.d/90-node-tuning.conf`, применять `sysctl -p <файл>`, а не `--system`. Модульные ключи — через `modules-load.d`. Никаких `iptables-save` всего ruleset. Idempotent: повторный запуск ничего не меняет.
5. **Verify**: перечитать рантайм-значения и реальный qdisc; сравнить дельты счётчиков «до/после»; для сетевых изменений — таймер авто-отката (например `systemd-run --on-active=120`), который отменяется после подтверждения, что SSH жив.
6. **Rollback**: одна команда, восстанавливает сохранённые значения и файлы, удаляет только свои правила (`iptables -D`) и свои юниты.
7. Часть настроек — **вне ноды**: keepalive/`connIdle`/логи Xray задаются в конфиг-профиле панели Remnawave; скрипт должен их только проверять и подсказывать.

### Предлагаемый базовый профиль (каждая строка обоснована в разделах 1–2)

```
# /etc/sysctl.d/90-node-tuning.conf — применять sysctl -p, значения не понижать
net.core.default_qdisc = fq                    # + tc qdisc replace на интерфейсе
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_base_mss = 1024
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_rmem = 4096 131072 16777216       # 33554432 при RAM >= 4 ГБ
net.ipv4.tcp_wmem = 4096 16384 16777216        # 33554432 при RAM >= 4 ГБ
net.core.somaxconn = 16384                     # затем рестарт Xray
net.ipv4.ip_local_port_range = 10000 65535
# conntrack — только если модуль загружен; модуль в /etc/modules-load.d/
net.netfilter.nf_conntrack_max = <max(текущее, 262144|524288 по RAM)>
net.netfilter.nf_conntrack_buckets = <= nf_conntrack_max>
net.netfilter.nf_conntrack_tcp_timeout_established = 7440
```

Условно (только при подтверждающих счётчиках): `netdev_max_backlog`, `netdev_budget`, RPS, RX ring, `tcp_retries2`, `tcp_mem`.

---

## 5. В чём я не уверен

- **BQL на virtio_net** и точное поведение cake `unlimited` на VPS: man-страница про BQL молчит; вывод «cake без bandwidth на VPS бесполезен» опирается на man («Most people will only need to set the bandwidth parameter») и на общую логику, прямого бенчмарка не нашёл. Утверждение, что cake дороже fq по CPU, — мнение.
- **BBR FAQ** (github.com/google/bbr) про выбор qdisc ничего не говорит; единственный первичный источник про pacing — комментарий в `tcp_bbr.c`. Номер версии «4.13» для внутреннего pacing взят из постановки задачи и общеизвестен, но по URL я его не подтвердил.
- **Размер записи conntrack** (≈ 0,3 КБ) — из старой рассылки; на современных ядрах проверять по `/proc/slabinfo`.
- **virtio ring resize «с 6.0»** — по дате патчей (август 2022, цикл 6.0), точный тег релиза не сверял.
- **`tcp_base_mss`**: Cloudflare (2015) писал о дефолте 512; на современных ядрах дефолт может уже быть 1024 — проверить на ноде.
- **Влияние `tcp_slow_start_after_idle` при BBR** — оценка «эффект меньше» без источника.
- **NOTRACK**: выигрыш не измерен и не подтверждён источником; риск высокий.
- **TFO и DPI в РФ** — мнение, источника нет.
- **Путь xray в контейнере remnanode** и то, как на конкретных нодах опубликован nginx selfsteal (host / unix-socket / bridge) — не проверял; от второго зависит допустимость NOTRACK.
- **journald** — рекомендация без проверенного URL.
- Версии документации: цитаты из docs.kernel.org относятся к текущему mainline; на ядрах 5.4/5.15 часть дефолтов иная (например, `tcp_rmem` max 6 МБ, `nf_conntrack_max` = 4×buckets до 5.15).
