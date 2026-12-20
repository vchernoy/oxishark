# oxishark в браузере (WebAssembly)

Страница `web/` разбирает pcap/pcapng у пользователя в браузере. Файл никуда не отправляется:
страница обращается только к собственному серверу за статикой (`index.html`, `app.js`, `worker.js`,
`pkg/*.wasm`), а CSP в `index.html` запрещает любые другие соединения (`connect-src 'self'`).
`tools/wasm/browser.mjs` проверяет в Chromium, что при разборе других запросов нет.

## Устройство

```
crates/oxishark-wasm   cdylib: StreamParser (куски файла на входе, строки TSV на выходе; ChunkParser + dissect из oxishark-core)
                       и parse_capture(bytes) -> JSON (весь файл сразу, read_capture)
web/                   index.html, app.js (таблица, фильтр, страницы), worker.js (чтение файла кусками, StreamParser)
web/examples/          три встроенных примера: small.pcap, varied.pcap, bad.pcap (в git)
tools/wasm/            build.sh, check.mjs (Node), browser.mjs (Chromium), serve.mjs (статика)
```

- `oxishark-core` остался без зависимостей, `unsafe_code = "forbid"`: он собирается под
  `wasm32-unknown-unknown` как есть. Зависимость `wasm-bindgen` только у `oxishark-wasm`.
- У `oxishark-wasm` те же lints, кроме `unsafe_code = "deny"` вместо `forbid`: макрос `#[wasm_bindgen]`
  порождает `unsafe`-обвязку, а `forbid` нельзя ослабить локально. Собственный код крейта без `unsafe`.
- Формат ответа `parse_capture`: `{"ok":true,"columns":[...],"rows":[[...],...],"warning":null|"..."}` или
  `{"ok":false,"error":"..."}`. Столбцы и ячейки те же, что в `oxishark table` (повторяющиеся поля через `|`).
- `StreamParser` (его использует страница): `push(chunk) -> String` и `finish() -> String` возвращают строки TSV
  (ячейки через табуляцию, `\n` в конце строки, без заголовка) для кадров, которые удалось закончить;
  `columns()` даёт заголовок, `error()` (не pcap/pcapng или пустой файл), `warning()` (файл оборван) и `frames()`
  читаются после вызовов. Склейка заголовка и строк побайтно равна выводу `oxishark table`.
- `cargo deny`: у транзитивной `unicode-ident` лицензия `(MIT OR Apache-2.0) AND Unicode-3.0`, поэтому
  `Unicode-3.0` добавлена в `deny.toml` (это зависимость времени сборки макроса, в `.wasm` кода нет).

## Сборка и проверка

```
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.130 --locked   # версия как у крейта wasm-bindgen
make wasm            # tools/wasm/build.sh -> web/pkg/ (не в git)
make wasm-check      # + cargo build --release + node tools/wasm/check.mjs
node tools/wasm/serve.mjs 8080   # http://127.0.0.1:8080/
node tools/wasm/browser.mjs corpus/synthetic/tcp_http.pcap shot.png   # нужен playwright
node tools/wasm/browser.mjs --examples shots/   # нажимает все три кнопки примеров, снимок каждого в shots/
```

`check.mjs` запускает Wasm в Node на всех `corpus/**/*.pcap[ng]` и сравнивает таблицу с выводом
`oxishark table` построчно, ячейка в ячейку (22 файла, 290 кадров в репозитории; на `corpus/generated`
ещё 7984 кадра: 0 расхождений). Файл, который CLI отвергает, должен отвергнуть и Wasm. В CI это задача `wasm`.

## Примеры («попробовать на примере»)

Три кнопки над таблицей загружают файлы из `web/examples/` (fetch на тот же origin, CSP не менялась)
и передают их в тот же Worker, что и выбранный файл. Файлы лежат в git и попадают в сборку как часть
`web/` (`pages.yml` публикует весь каталог; `tools/wasm/build.sh` проверяет, что они на месте).

| Файл | Размер | Что внутри | Откуда |
|---|---|---|---|
| `small.pcap` | 518 Б, 5 кадров | рукопожатие TCP, HTTP GET и ответ 200: с него удобно начать | копия `corpus/synthetic/tcp_http.pcap` (`gen_synthetic.py`) |
| `varied.pcap` | около 1,1 МБ, 531 кадр | настоящий трафик loopback: HTTP (keep-alive, 404, POST, JSON, крупные ответы), DNS (A, AAAA, NXDOMAIN), UDP (эхо, ICMP port unreachable), TCP: отказ в соединении и RST, ICMP ping, TLS 1.2/1.3 (`openssl s_server` с самоподписанным сертификатом, curl и `openssl s_client`) | снят заново `tools/corpus/gen_examples.py` (root, dumpcap, openssl, curl, scapy); только локальный трафик контейнера и имена example.com / localhost |
| `bad.pcap` | около 22 КБ, 182 кадра | ретрансмиты, дубликаты и перестановка сегментов TCP, усечённые на разных смещениях кадры, испорченные заголовки (IHL, длины, смещение данных TCP, версия IP, ethertype, циклическая ссылка в DNS), случайный мусор | `gen_examples.py bad`, детерминированно (scapy, seed 38) |

Пересборка: `python3 tools/corpus/gen_examples.py` (или с одним из имён `small`, `varied`, `bad` после
каталога вывода). `varied.pcap` каждый раз записывается заново, поэтому байты различаются; после
пересъёмки проверьте `node tools/wasm/browser.mjs --examples`. В `corpus/` примеры не лежат, оракул
(`make oracle`) их не сравнивает; таблицу страницы с `oxishark table` сверяет `browser.mjs`.

## Большие файлы

Размера файла страница не ограничивает (прежние 1 ГиБ, `MAX_BYTES`, убраны). Файл не попадает в память
целиком ни в JS, ни в Wasm:

- worker читает его кусками по 4 МиБ (`File.slice().arrayBuffer()`) и сразу передаёт каждый кусок в
  `StreamParser.push`. Тот же разборщик (`ChunkParser` в `oxishark-core`), что у CLI (`CaptureReader`), хранит
  только байты незаконченной записи; готовые кадры разбираются по срезам этого буфера без копирования;
- строки возвращаются пачкой на каждый кусок и уходят на основную страницу `postMessage`; больше нет одного
  огромного JSON и массива массивов ячеек: страница хранит одну строку (ячейки через табуляцию) на кадр, около
  250 байт на кадр;
- память Wasm не зависит от размера файла (кусок 4 МиБ, запись, строки пачки); растёт только память вкладки под
  таблицу: ~250 МиБ на 1 млн кадров. Измерено в headless Chromium (158): файл 1,7 ГБ (4 млн кадров) разобран за
  39 с, куча страницы 1,0 ГиБ, весь процесс renderer 1,3 ГиБ; 425 МБ (1 млн кадров) за 10 с, куча 257 МиБ.
  Предел теперь не размер файла, а число кадров, которое вкладка может держать в памяти (выше 4 млн кадров
  не измерялось);
- таблица выводится страницами по 500 строк, фильтр (подстрока без учёта регистра) работает по всем строкам.

Проверки: `tools/wasm/check.mjs` прогоняет `StreamParser` с кусками в 1, 7, 64, 4096 байт и 1 МиБ и на обрезках
малых файлов в каждой позиции и сверяет с `oxishark table` (строки и предупреждение);
`tools/wasm/browser.mjs --all` открывает через страницу все файлы `corpus/` и сверяет первую и последнюю страницы
с CLI (файл, который CLI отвергает, должен дать ошибку на странице).

## Публикация на GitHub Pages

Workflow `.github/workflows/pages.yml` собирает `web/` и выкладывает его через `actions/deploy-pages`
(по push в `main` и вручную). **Владелец репозитория должен один раз включить Pages:
Settings -> Pages -> Source: GitHub Actions.** Без этого шаг `deploy` падает, остальные проверки не затронуты.
