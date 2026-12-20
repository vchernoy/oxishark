# Тестовые данные

| Каталог | Что внутри | Откуда | В git |
|---|---|---|---|
| `synthetic/` | 7 файлов: DNS, TCP+HTTP, TCP-опции, ARP/ICMP/ICMPv6, VLAN, IPv4-фрагменты, битые кадры | `tools/corpus/gen_synthetic.py` (scapy), детерминированно | да |
| `loopback/` | 5 небольших снимков настоящего трафика ядра Linux (HTTP, DNS) | `tools/corpus/capture_loopback.py` (нужен root и tshark) | да; `http_big.pcap` (2 МБ) нет |
| `generated/` | 3000 случайных кадров, в т.ч. усечённые и с испорченным байтом, 2400 ICMP/ICMPv6-ошибок с вложенным пакетом (`nested_seed*.pcap`, `tools/corpus/gen_nested.py`), 3000 DNS-сообщений, собранных побайтно (`dns_seed*.pcap`, `tools/corpus/gen_dns.py`) и 3000 HTTP-сегментов (`http_seed*.pcap`, `tools/corpus/gen_http.py`) | `tools/corpus/gen_random.py <dir> <seed>`, детерминированно по seed | нет, `make corpus` |

Сторонних захватов трафика в репозитории нет: всё сгенерировано здесь или снято на локальном
интерфейсе, поэтому вопросов лицензии на данные нет. Если добавлять чужие образцы (например,
коллекцию Wireshark), сначала проверьте лицензию каждого файла и положите их в отдельный каталог
с записью об источнике.
