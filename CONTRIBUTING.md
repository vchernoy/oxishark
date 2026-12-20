# Участие в разработке

1. `make ci` должен проходить локально (нужны `tshark`, `scapy`, `cargo-deny`, `ruff`).
2. Новое поле или протокол: добавьте имя поля в `tools/oracle/fields.py` и в `COLUMNS`
   (`crates/oxishark-core/src/table.rs`). Имена полей берутся у tshark без изменений.
3. Расхождение с tshark на битом или усечённом кадре фиксируйте правилом в `dissect.rs` с комментарием
   «что делает tshark» и записью в `docs/tshark-behaviour.md`. Правило без доказательства (кадра, где
   оно видно) не добавляйте.
4. Пороги в `make oracle` только растут. Если согласие упало, это регрессия. Правило, зависящее от версии tshark, пишется
   через `Compat` (`V42` / `V46Early` / `V46`) и проверяется на обеих версиях (`OXISHARK_COMPAT=4.2|4.6.4|4.6.10`, оракул ставит сам); граничные
   случаи добавляйте в `tools/corpus/gen_edge.py`, тест на правило в `crates/oxishark-core/tests/tshark_rules.rs`.
   Похожее на дефект самого tshark (воспроизводится на новейшей 4.6.x) оформляется черновиком в `docs/upstream/`: ничего
   в трекер Wireshark не отправляется.
3a. A field becomes filterable once it is in the registry `crates/oxishark-filter/src/registry.rs` (name, type, where the value comes from); a test there checks that the name is in `COLUMNS`. Also add expressions using it to `tools/oracle/filters.py`.
5. Паники недопустимы: доступ к байтам только через `get`, тест на устойчивость должен проходить.

## Фаззинг

Каталог `fuzz/` (cargo-fuzz, libFuzzer) вне основного workspace и вне `make ci`; нужен nightly:

```
rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz --locked
make fuzz-smoke                    # каждая цель по 45 с (FUZZ_TIME=60 make fuzz-smoke)
cd fuzz && cargo +nightly fuzz run read_capture -- -dict=dictionary.dict
```

Цели: `read_capture` (pcap/pcapng), `dissect_frame` (первый байт выбирает linktype, остальное кадр),
`cli_table` (разбор файла и вывод TSV), `filter_parse` (any text as a display filter: parse and evaluate without panics). Начальный корпус `make fuzz-seed` копирует из `corpus/` в
`fuzz/corpus/` (в git не входит). Ночной запуск: `.github/workflows/fuzz.yml` (по 30 минут на цель,
корпус в `actions/cache`, при падении артефакт `fuzz-crash-<цель>`).

Найденное падение:

1. Минимизировать: `cargo +nightly fuzz tmin <цель> fuzz/artifacts/<цель>/crash-...`
2. Вывести в hex: `xxd -p` минимизированного файла; завести issue с этим hex.
3. Регрессионный тест в `crates/oxishark-core/tests/`: вставить байты массивом и вызвать
   `read_capture`/`dissect`/`to_tsv` как это делает цель; тест падает до исправления.
4. Исправить минимальным изменением, отдельным PR.

Дальше (не сделано): дифференциальный режим с tshark на тех же входах.
