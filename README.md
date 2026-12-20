# oxishark

Анализатор сетевого трафика на Rust, каждое поле которого сверяется с tshark.
*A packet analyzer in safe Rust whose every dissected field is checked against tshark's output.*

**Состояние: этап 0, DNS и HTTP.** Читает `pcap` и `pcapng`, разбирает raw IP и Ethernet (+802.1Q/QinQ), ARP, IPv4, IPv6
(с расширениями), ICMP, ICMPv6, TCP (порты, seq/ack, флаги, окно, опции MSS/WScale/Timestamp), UDP, DNS
(UDP/TCP: заголовок, вопросы, адреса A), HTTP/1.x (метод, URI, версия, код, `Host`, `Content-Length`; в одном сегменте). Без `unsafe` и без внешних зависимостей. Не умеет пока: пересборку потоков,
линк-типы кроме Ethernet и raw IP (101, 228, 229, 12, 14); Linux cooked и BSD null впереди.

## Идея

Разбор протоколов это работа с недоверенными байтами: ошибки памяти в Wireshark находят
регулярно. Здесь разборщики на безопасном Rust, а правильность определяет **оракул**: tshark.
Для каждого поля, которое мы заявили как поддерживаемое, оракул сравнивает наше значение с его
значением. Цель задана числом и проверяется автоматически, поэтому новые разборщики можно
поручать агентам: «довести расхождения по протоколу X до нуля».

## Быстрый старт

```bash
cargo build --release
target/release/oxishark table corpus/synthetic/tcp_http.pcap   # TSV: колонка на поле
target/release/oxishark -r corpus/synthetic/tcp_http.pcap -T fields -e frame.number -e ip.src -E header=y   # как tshark
make ci                                                         # fmt, clippy, tests, docs, deny, oracle
```

Для оракула нужны `tshark` и `scapy` (`pip install -r tools/requirements.txt`).

## Результат сверки с tshark 4.2.2

| Набор | Кадров | Согласие |
|---|---|---|
| `corpus/synthetic` (руками, в т.ч. битые кадры, raw IP пяти типов канала) | 239 | 100% |
| `corpus/loopback` (настоящий трафик ядра Linux; ещё 114 кадров в необязательном `http_big`) | 51 | 100% |
| `corpus/generated` (3000 случайных, в т.ч. усечённые и испорченные, 2400 ICMP-ошибок с вложенным пакетом, 3000 DNS-сообщений, 3000 HTTP-сегментов и 3963 кадра raw IP) | 15963 | **99.99%** |

Оговорка: правила для «битых» кадров подбирались по расхождениям, в том числе на `generated`.
Честная проверка обобщения это новый набор (`python3 tools/corpus/gen_random.py corpus/generated 3`)
или чужие образцы трафика. Подробности и найденные особенности tshark:
[`docs/tshark-behaviour.md`](docs/tshark-behaviour.md).

### Известные пробелы
- Вложенные пакеты в ICMP/ICMPv6-ошибках (`4|12`) теперь разбираются, см. `docs/tshark-behaviour.md`.
  Остались расхождения версий tshark (TCP короче 16 байт, ошибка внутри ошибки) и IPv4 options нестандартного вида.
- DNS: нет эвристики для UDP-портов вне 53/5353/5355, нет разбора расширенных меток и петель указателей, редкие
  записи с неверной длиной данных.
- HTTP: нет пересборки TCP (сообщение, растянутое на несколько сегментов, не склеивается), угадывание порта
  «помнится» у tshark за потоком, у нас нет; редкие случаи с продолжением строк заголовка; HTTP/2 и HTTPS не разбираются.
- **Усечённые заголовки**: у каждого разборщика tshark свой порог, после которого он перестаёт
  выдавать поля. Для TCP, ARP, IPv4, ICMP выяснено; для ICMPv6, UDP, IPv4 с options остаются единичные
  расхождения.
- Не проверено на настоящем трафике: IPv6 (в окружении разработки не было IPv6 на `lo`), потери и
  перестановки пакетов.

## Бенчмарки

`make bench`, `make bench-mem`, `make bench-mawi` сравнивают скорость и память с tshark на одних и тех же
аргументах `-T fields`; результаты и выводы в [docs/benchmarks.md](docs/benchmarks.md). Кратко: на
текущем наборе протоколов oxishark быстрее tshark в ~8-25 раз, но на больших файлах с крупными
кадрами занимает больше памяти (читает файл целиком).

## Структура

```
crates/oxishark-core   библиотека: чтение pcap/pcapng, разборщики, TSV-вывод
crates/oxishark-cli    бинарник `oxishark`
crates/oxishark-wasm   обёртка для браузера (wasm-bindgen): байты файла -> JSON таблицы
web/                   статическая страница: разбор pcap в браузере, файл не уходит с машины (docs/wasm.md); `web/examples/` - три примера для кнопок на странице (`tools/corpus/gen_examples.py`)
tools/oracle           сверка с tshark (Python): fields.py, tshark_table.py, compare.py, run_all.py, flags.py (флаги CLI)
tools/corpus           генераторы тестовых данных (scapy, снимки с loopback)
corpus/                тестовые pcap (см. corpus/README.md)
docs/                  заметки о поведении tshark
```

## Качество кода

- `unsafe_code = "forbid"`; clippy `pedantic` + `indexing_slicing`/`unwrap_used`/`expect_used`/`panic`
  как предупреждения, в CI `-D warnings`. Любой доступ к байтам через `get(..)`, паник на входе нет.
- Тесты `crates/oxishark-core/tests/robustness.rs`: все префиксы известных пакетов, 200 тыс.
  случайных искажений, случайные байты и мусорные файлы. Настоящий фаззинг (`cargo-fuzz`) в планах.
- `cargo deny` (лицензии, advisories), `ruff` для Python, `rustfmt`, `.editorconfig`.

## Планы

Подробно: [`ROADMAP.md`](ROADMAP.md). Коротко:

1. Этап 1: пересборка TCP, таблица потоков (DNS и HTTP/1.1 уже есть).
2. Флаги и форматы вывода, совместимые с tshark (`-r`, `-T fields -e`, `-Y`, `-T json`, `-T ek` и далее),
   каждый проверяется запуском tshark с теми же флагами и сравнением вывода.
3. `cargo-fuzz`; MCP-сервер для агентов; сборка в WASM (сделана: `docs/wasm.md`, страница `web/`).

## Лицензия

`MIT OR Apache-2.0`, на выбор.
