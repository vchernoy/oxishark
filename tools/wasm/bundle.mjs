// Run by build.sh from the repository root. Nothing here reads user captures.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const options = {
  bundle: true, format: "iife", target: "es2020", minify: true,
  // wasm-bindgen also emits an unused URL-based initializer. Only initSync survives bundling.
  logOverride: { "empty-import-meta": "silent" },
  loader: { ".pcap": "binary", ".wasm": "binary" },
};
await build({ ...options, entryPoints: ["web/worker.js"], outfile: "web/pkg/worker.txt" });
await build({ ...options, entryPoints: ["web/eve-worker.js"], outfile: "web/pkg/eve.txt" });
await build({ ...options, entryPoints: ["web/app.js"], outfile: "web/pkg/app.js" });

// For file:// there are no separate assets, service worker or origin storage.
// Authorize only the two exact inline blocks. esbuild escapes embedded </script>.
const js = readFileSync("web/pkg/app.js", "utf8");
const css = readFileSync("web/style.css", "utf8");
const hash = (s) => "'sha256-" + createHash("sha256").update(s).digest("base64") + "'";
if (/<\/script/i.test(js) || /<\/style/i.test(css)) throw Error("unsafe closing tag");
const html = readFileSync("web/index.html", "utf8")
  .replaceAll('href="docs/', 'href="https://oxishark.org/docs/')
  .replace("script-src 'self'", "script-src " + hash(js))
  .replace("style-src 'self'", "style-src " + hash(css))
  .replace("worker-src 'self' blob:; img-src 'self'; manifest-src 'self'", "worker-src blob:")
  .replace(/^<link rel="(manifest|icon|canonical)".*\n/gm, "")
  .replace(/^ +· <a .*href="pkg\/.*\n/gm, "")
  .replace('<link rel="stylesheet" href="style.css">', () => `<style>${css}</style>`)
  .replace('<script src="pkg/app.js"></script>', () => `<script>${js}</script>`);
writeFileSync("web/pkg/oxishark.html", html);
