const numeric = new Set(["count", "int", "port", "time", "interval", "double"]);
let collator;
function compareText(a, b) {
  collator ??= new Intl.Collator("en", { numeric: true });
  return collator.compare(a, b);
}

// Compare plain decimals without rounding long counts or fractional timestamps
// to a JS Number. Keep unset, valid and non-standard cells in distinct groups.
function decimal(value) {
  if (value === "-") return { group: 0 };
  const match = /^([+-]?)([0-9]+)(?:\.([0-9]+))?$/.exec(value);
  if (!match) return { group: 2, value };
  const whole = match[2].replace(/^0+/, "");
  const fraction = match[3] ?? "";
  let end = fraction.length;
  while (end && fraction[end - 1] === "0") end--;
  const sign = match[1] === "-" && (whole || end) ? -1 : 1;
  return { group: 1, sign, whole, fraction: fraction.slice(0, end) };
}

function compareDecimal(a, b) {
  if (a.group !== b.group) return a.group - b.group;
  if (a.group === 0) return 0;
  if (a.group === 2) return compareText(a.value, b.value);
  if (a.sign !== b.sign) return a.sign - b.sign;
  if (a.whole.length !== b.whole.length) return (a.whole.length - b.whole.length) * a.sign;
  if (a.whole !== b.whole) return a.whole < b.whole ? -a.sign : a.sign;
  if (a.fraction === b.fraction) return 0;
  return a.fraction < b.fraction ? -a.sign : a.sign;
}

function ordered(rows, columns, sort, direction) {
  if (sort < 0) return direction === 1 ? rows : rows.slice().reverse();
  const [, type, known] = columns[sort];
  const useNumber = known && numeric.has(type);
  const compare = useNumber ? compareDecimal : compareText;
  // Extract just one sort key per matching row. Stable ties keep source
  // order in both directions. Never mutate the original row list.
  const keyed = rows.map(row => {
    const cell = row.text.split("\t", sort + 1)[sort];
    return { row, key: useNumber ? decimal(cell) : cell };
  });
  keyed.sort((a, b) => direction * compare(a.key, b.key));
  return keyed.map(entry => entry.row);
}

// The native reader validates the whole selection and supplies the schema and
// exact source lines. Display original TSV text, including unprojected fields.
export function logPages(bytes, sizes, inspect) {
  const metadata = JSON.parse(inspect(bytes, sizes));
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let start = 0;
  const sources = metadata.map(({ lines }, i) => {
    const end = start + sizes[i];
    const source = decoder.decode(bytes.subarray(start, end)).split(/\r?\n/);
    start = end;
    return lines.map((line) => ({ line, text: source[line - 1] }));
  });
  // Retain only the latest selection so paging never repeats the sort.
  let view;
  return {
    logs: metadata.map(({ lines, ...schema }) => ({ ...schema, count: lines.length })),
    page({ index, query, offset, field = -1, sort = -1, direction = 1 }) {
      if (!view || view.index !== index || view.query !== query || view.field !== field ||
          view.sort !== sort || view.direction !== direction) {
        const source = sources[index];
        const filtered = query ? source.filter(({ text }) =>
          (field < 0 ? text : text.split("\t", field + 1)[field]).includes(query)) : source;
        const matches = ordered(filtered, metadata[index].columns, sort, direction);
        view = { index, query, field, sort, direction, matches };
      }
      const { matches } = view;
      const rows = matches.slice(offset, offset + 25).map(({ line, text }) => [line, ...text.split("\t")]);
      return { index, offset, count: matches.length, rows };
    },
  };
}
