// The display filter parser accepts two-digit byte escapes for ASCII controls.
// Escape the original characters once so a literal backslash stays literal.
export function filterString(value) {
  const text = value.replace(/["\\\x00-\x1f\x7f]/g, c =>
    c === '"' || c === "\\" ? "\\" + c : "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
  return '"' + text + '"';
}
