// A small, static index for the browser's own Find command. No script or
// network request is needed to search the generated page.
import { escape } from "./docs-navigation.mjs";

const MAX_BYTES = 512 * 1024;

// The builder escapes raw HTML and creates the heading IDs. Take the actual
// rendered headings, including disambiguated duplicates, rather than slugging
// the Markdown a second time. Strip generated tags, retaining their text.
function plain(html) {
  return html.replace(/<(?:[^>"']|"[^"]*"|'[^']*')*>/g, " ")
    .replace(/&(amp|lt|gt|quot|apos|#39|#x27);/g, (_, name) => ({
      amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'", "#x27": "'",
    })[name])
    .replace(/\s+/g, " ").trim();
}

function firstTerms(text, pattern, limit) {
  const terms = new Set();
  for (const m of text.matchAll(pattern)) {
    if (m[0].length <= 64) terms.add(m[0]);
    if (terms.size >= limit) break;
  }
  return [...terms];
}

function keywords(text) {
  return [
    ...firstTerms(text, /(?<![\w-])(?:--[a-z][\w-]*|-[A-Za-z]|-2(?!\.\d))(?=$|[^\w-])/g, 12),
    ...firstTerms(text, /(?<![\w.])(?:[a-z][a-z0-9_]*\.)+[a-z][a-z0-9_]*(?![\w.])/g, 24),
    ...firstTerms(text, /\b[A-Z][A-Z0-9_]{2,}\b/g, 12),
  ];
}

// These alternative topic names point to the guides which explain them. They
// do not claim that the exact phrases occur in a guide's Markdown.
const ALIASES = new Map([
  ["tcp-history.html", "Incomplete analysis, discarded history, evicted flows"],
]);

export function topicIndex(pages) {
  const blocks = pages.map(([output, title, rendered]) => {
    const headings = [...rendered.matchAll(/<h([1-6]) id="([^"]*)">([\s\S]*?)<\/h\1>/g)];
    const pageLink = `<a href="${escape(output)}">${escape(title)}</a>`;
    const alias = ALIASES.get(output);
    const entries = headings.map((heading, i) => {
      const end = headings[i + 1]?.index ?? rendered.length;
      const terms = keywords(plain(rendered.slice(heading.index, end)));
      return `<li><a href="${escape(output + "#" + heading[2])}">${escape(plain(heading[3]))}</a>${terms.length ? ` — ${terms.map(term => `<code>${escape(term)}</code>`).join(", ")}` : ""}</li>`;
    });
    return `<section><h2>${pageLink}</h2>${alias ? `<p>${escape(alias)}</p>` : ""}\n<ul>\n${entries.join("\n")}\n</ul></section>`;
  });
  const html = blocks.join("\n");
  if (Buffer.byteLength(html, "utf8") > MAX_BYTES) throw Error("documentation topic index exceeds 512 KiB");
  return html;
}
