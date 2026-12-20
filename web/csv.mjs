// RFC 4180: preserve cell contents, including embedded CR and LF.
export const csvLine = cells => cells.map(value => /[",\r\n]/.test(value)
  ? '"' + value.replaceAll('"', '""') + '"' : value).join(",") + "\r\n";
