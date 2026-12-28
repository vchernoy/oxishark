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
  return {
    logs: metadata.map(({ lines, ...schema }) => ({ ...schema, count: lines.length })),
    page({ index, query, offset, field = -1 }) {
      const source = sources[index];
      const matches = query ? source.filter(({ text }) =>
        (field < 0 ? text : text.split("\t", field + 1)[field]).includes(query)) : source;
      const rows = matches.slice(offset, offset + 25).map(({ line, text }) => [line, ...text.split("\t")]);
      return { index, offset, count: matches.length, rows };
    },
  };
}
