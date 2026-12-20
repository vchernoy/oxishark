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
target/release/oxishark -r corpus/synthetic/tcp_http.pcap -Y 'tcp.port == 80 and ip.src == 10.0.0.0/8' -T fields -e frame.number   # отображаемый фильтр
make ci                                                         # fmt, clippy, tests, docs, deny, oracle
```

Для оракула нужны `tshark` и `scapy` (`pip install -r tools/requirements.txt`).

## Результат сверки с tshark

oxishark подражает выбранной версии tshark (профиль `Compat`, переменная `OXISHARK_COMPAT=4.2|4.6.4|4.6.10`, оракул ставит её
по `tshark -v`), поэтому согласие на обеих версиях одно:

| Набор | Кадров | tshark 4.2.2 | tshark 4.6.4 (CI) | tshark 4.6.10 |
|---|---|---|---|---|
| `corpus/synthetic` (руками и граничные случаи `edge_seed100`: IPv4 options, фрагменты IPv6, длины UDP, короткие и битые TCP, эвристика DNS, имена DNS, обрезка на каждой длине) | 1371 | 100% | 100% | 100% |
| `corpus/loopback` (настоящий трафик ядра Linux; ещё 114 кадров в необязательном `http_big`) | 162 | 100% | 100% | 100% |
| `corpus/generated` (случайные, в т.ч. усечённые и испорченные, ICMP-ошибки с вложенным пакетом, DNS, HTTP, raw IP, граничные случаи `edge_seed1..2`) | 24645 | **100%** | **100%** | **100%** |
| флаги `-r -T fields -e -E -c -n -q` (`make oracle`, `flags`) на тех же наборах, вывод побайтно | около 4100 запусков | 100% | 100% | 100% |
| отображаемые фильтры `-Y` (`make oracle`, `filters.py`): множество прошедших кадров, ~230 выражений на корпус и случайные | см. `docs/tshark-behaviour.md` | 100% (известные расхождения разбора вынесены в issue) | проверяет CI | не проверялось |

До этой работы на `generated` было 99.99% (4.2.2) и 99.94% (4.6.10), IPv6 в отчёте показывал 99.8% (на текущих корпусах он уже был
100%); оракул сравнивал текст без учёта регистра, теперь учитывает.

Оговорка: правила для «битых» кадров подбирались по расхождениям, в том числе на `generated` и `edge`. Честная проверка обобщения
это свежие семена (`python3 tools/corpus/gen_random.py corpus/gen3 7`, `python3 tools/corpus/gen_edge.py corpus/gen3 11`)
или чужие образцы трафика: на `gen_edge` с новыми семенами расхождений нет, на `gen_random` 7 и 8 остаётся несколько ячеек HTTP.
Подробности и найденные особенности tshark: [`docs/tshark-behaviour.md`](docs/tshark-behaviour.md); похожее на дефекты
tshark (черновики, ничего не отправлено): [`docs/upstream/`](docs/upstream/).

### Известные пробелы
- HTTP: нет пересборки TCP (сообщение, растянутое на несколько сегментов, не склеивается), угадывание порта
  «помнится» у tshark за потоком, у нас нет; продолжение строк заголовка (`\t` в начале строки), пустой `Host:` и тело с
  `Transfer-Encoding: chunked`, в котором дальше идёт ещё одно сообщение; HTTP/2 и HTTPS не разбираются. На свежих семенах
  `gen_random` это единицы ячеек.
- DNS: типы записей с собственным разбором в tshark (SRV, NAPTR, DNSKEY ...) проверяются только на отсутствие исключений
  по общей длине; порты, которые забирают другие разборщики UDP, взяты из скана (`tools/oracle/scan_ports.py`), а не из
  их кода; порт 5000 на 4 байтах данных не смоделирован.
- Опции TCP: MP_JOIN (MPTCP подтип 2) с длиной от 4 бросает исключение в зависимости от данных, не смоделировано.
- Не проверено на настоящем трафике: IPv6 (в окружении разработки не было IPv6 на `lo`), потери и перестановки пакетов.

## Бенчмарки

`make bench`, `make bench-mem`, `make bench-mawi` сравнивают скорость и память с tshark на одних и тех же
аргументах `-T fields`; результаты и выводы в [docs/benchmarks.md](docs/benchmarks.md). Кратко: на
текущем наборе протоколов oxishark быстрее tshark в ~8-25 раз, но на больших файлах с крупными
кадрами занимает больше памяти (читает файл целиком).

## Структура

```
crates/oxishark-core   библиотека: чтение pcap/pcapng, разборщики, TSV-вывод
crates/oxishark-filter язык отображаемых фильтров (`-Y`): разбор, реестр полей, эталонный вычислитель; без зависимостей
crates/oxishark-cli    бинарник `oxishark`
crates/oxishark-wasm   обёртка для браузера (wasm-bindgen): байты файла -> JSON таблицы
web/                   статическая страница: разбор pcap в браузере, файл не уходит с машины (docs/wasm.md); `web/examples/` - три примера для кнопок на странице (`tools/corpus/gen_examples.py`)
tools/oracle           сверка с tshark (Python): fields.py, tshark_table.py, compare.py, run_all.py, flags.py (флаги CLI), filters.py (`-Y`)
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
