// Build static pages only. No Markdown renderer or external resources in the browser.
import { copyFileSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path/posix";
import { exerciseFromSearch, getExercise } from "../../web/exercises.mjs";
import { Marked } from "marked";
import { escape, navigation } from "./docs-navigation.mjs";
import { topicIndex } from "./docs-topic-index.mjs";

const read = path => readFileSync(path, "utf8");
const repo = "https://github.com/vchernoy/oxishark";
const csp = read("web/index.html").match(/<meta http-equiv="Content-Security-Policy"[^>]+>/)[0];
const pages = new Map([["README.md", "index.html"]]);
for (const file of readdirSync("docs").sort()) {
  if (file.endsWith(".md")) pages.set("docs/" + file, basename(file, ".md") + ".html");
}
const site = "https://oxishark.org/";
const titles = new Map([...pages.keys()].map(path => [path, read(path).match(/^# (.+)$/m)[1]]));
const contents = navigation([...pages].slice(1).map(([path, output]) => [output, titles.get(path)]));

// Only catalog examples become local downloads. No user path, filter or
// capture URL is passed to the analyzer.
const downloads = new Set();
function link(source, href) {
  // GitHub needs a public URL. A generated guide should open its own build,
  // including when the whole site is served locally without Internet access.
  if (href.startsWith("https://oxishark.org/?exercise=")) {
    const lesson = exerciseFromSearch(href.slice("https://oxishark.org/".length));
    if (!lesson) throw Error(`${source}: invalid exercise URL ${href}`);
    return "../index.html?exercise=" + lesson.id;
  }
  const rawExamples = "https://raw.githubusercontent.com/vchernoy/oxishark/main/web/examples/";
  if (href.startsWith(rawExamples)) href = "../web/examples/" + href.slice(rawExamples.length);
  if (href.startsWith("../web/examples/")) {
    const id = /^\.\.\/web\/examples\/([a-z]+)\.pcap$/.exec(href)?.[1];
    const example = getExercise(id);
    if (!example) throw Error(`${source}: unknown exercise link ${href}`);
    const target = "examples/" + example.filename;
    downloads.add(target);
    return "../" + target;
  }
  if (/^https?:\/\//.test(href) || href.startsWith("#")) return href;
  if (/^\.\.\/\.\.\/issues\/\d+$/.test(href)) return repo + href.slice(5);
  const [relative, anchor] = href.split("#");
  const path = join(dirname(source), relative);
  if (pages.has(path)) return pages.get(path) + (anchor ? "#" + anchor : "");
  if (path.startsWith("../") || path.startsWith("/") || path.includes(":")) throw Error(href);
  return repo + (path.endsWith("/") ? "/tree/main/" : "/blob/main/") + path + (anchor ? "#" + anchor : "");
}

// Pictures are served from our own origin (the page's CSP allows nothing else), so only docs/images/ is accepted.
function image(source, href) {
  const path = join(dirname(source), href);
  if (!/^docs\/images\/[\w-]+\.(svg|png)$/.test(path)) throw Error(`${source}: image outside docs/images/: ${href}`);
  mkdirSync("web/docs/images", { recursive: true });
  copyFileSync(path, "web/" + path);
  return path.slice("docs/".length);
}

mkdirSync("web/docs", { recursive: true });
const indexPage = "topic-index.html";
if ([...pages.values()].includes(indexPage)) throw Error("documentation topic index conflicts with a guide");
const indexed = [];
for (const [source, output] of pages) {
  const ids = new Set();
  const markdown = new Marked({ renderer: {
    html({ text }) { return escape(text); },
    image({ href, text }) { return `<img src="${escape(image(source, href))}" alt="${escape(text)}">`; },
    link({ href, tokens }) {
      if (href.startsWith("mailto:")) return this.parser.parseInline(tokens);
      return `<a href="${escape(link(source, href))}">${this.parser.parseInline(tokens)}</a>`;
    },
    heading({ depth, tokens, text }) {
      const slug = text.toLowerCase().replace(/[^\p{L}\p{N}_ -]/gu, "").replace(/ +/g, "-");
      let id = slug;
      for (let i = 1; ids.has(id); i++) id = slug + "-" + i;
      ids.add(id);
      return `<h${depth} id="${id}">${this.parser.parseInline(tokens)}</h${depth}>\n`;
    },
  } });
  const rendered = markdown.parse(read(source));
  indexed.push([output, titles.get(source), rendered]);
  writeFileSync("web/docs/" + output, `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
${csp}
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${source === "README.md" ? "OxiShark documentation" : escape(titles.get(source)) + " · OxiShark"}</title>
<link rel="canonical" href="${site}docs/${output === "index.html" ? "" : output}">
<link rel="stylesheet" href="../docs.css">
</head><body>
<nav><a href="../index.html">Analyzer</a> · <a href="index.html">Documentation</a> · <a href="privacy.html">Privacy</a></nav>
${source === "README.md" ? `<h2>Guides</h2><p><a href="${indexPage}">Find a topic, command flag, or protocol field</a></p>` + contents + `<p>The hosted analyzer and its built-in examples are cached for offline use, but the documentation pages are not precached.\nTo browse all generated guides without Internet access, keep the built web directory and serve it locally\n(see <a href="wasm.html#building-and-checking">Building and checking</a>).\nThe standalone analyzer HTML does not contain the guides.</p>` : ""}
<main>${rendered}</main>
</body></html>\n`);
}

writeFileSync("web/docs/" + indexPage, `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
${csp}
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Documentation topic index · OxiShark</title>
<link rel="canonical" href="${site}docs/${indexPage}">
<link rel="stylesheet" href="../docs.css">
</head><body>
<nav><a href="index.html">Documentation</a> · <a href="../index.html">Analyzer</a></nav>
<main><h1>Documentation topic index</h1>
<div id="topic-search" hidden>
<label for="topic-query">Find a guide, heading, flag or field</label>
<input id="topic-query" type="search" maxlength="128" autocomplete="off" spellcheck="false" aria-describedby="topic-help">
<span id="topic-help">Try tcp.stream or -Y. Short flags are case-sensitive (-t and -T differ). Tab to the results. Escape clears the search.</span>
<p id="topic-status" role="status"></p>
</div>
<script defer src="../docs-search.js"></script>
<noscript><p>Use your browser's Find command to search guide titles, headings, flags and fields.</p></noscript>
<p>The index also works without JavaScript. Keep the built web directory and serve it locally to browse this page and its linked guides without Internet access. The hosted analyzer does not precache documentation.</p>
${topicIndex(indexed)}
</main>
</body></html>\n`);

// For search engines; web/robots.txt names it. The same addresses as the canonical links above.
writeFileSync("web/sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${["", "docs/", ...[...pages.values()].filter(p => p !== "index.html").map(p => "docs/" + p), "docs/" + indexPage]
  .map(path => `<url><loc>${site}${path}</loc></url>`).join("\n")}
</urlset>
`);

// Validate the generated links and the analyzer's entry points on every build.
const files = new Map(["index.html", "docs/" + indexPage, ...Array.from(pages.values(), p => "docs/" + p)]
  .map(path => [path, read("web/" + path)]));
for (const [source, html] of files) {
  for (const [, href] of html.matchAll(/<a [^>]*href="([^"]+)"/g)) {
    if (/^https?:/.test(href) || href.startsWith("pkg/")) continue;
    const [relative, anchor] = href.split("#");
    if (href.startsWith("../index.html?") && exerciseFromSearch(href.slice("../index.html".length))) continue;
    const target = relative ? join(dirname(source), relative) : source;
    if (downloads.has(target) && !anchor) {
      if (!readFileSync("web/" + target).length) throw Error(`empty example: ${target}`);
      continue;
    }
    if (!files.has(target) || (anchor && !files.get(target).includes(` id="${anchor}"`))) {
      throw Error(`${source}: broken link to ${href}`);
    }
  }
}
