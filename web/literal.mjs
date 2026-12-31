// A value of the details as the display filter writes it, by the kind of its field.
export function filterLiteral(kind, value) {
  if (kind === "string") return filterString(value);
  if (kind !== "bytes") return value;
  // Pairs with colons: "10" alone would be the decimal number.
  const pairs = value.match(/^(?:[0-9a-f]{2})+$/) ? value.match(/../g) : [];
  if (pairs.length === 0) return '""';
  return pairs.length === 1 ? pairs[0] + ":" : pairs.join(":");
}

// The display filter parser accepts two-digit byte escapes for ASCII controls.
// Escape the original characters once so a literal backslash stays literal.
export function filterString(value) {
  const text = value.replace(/["\\\x00-\x1f\x7f]/g, c =>
    c === '"' || c === "\\" ? "\\" + c : "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
  return '"' + text + '"';
}
