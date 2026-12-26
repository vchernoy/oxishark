import { test } from "node:test";
import assert from "node:assert/strict";
import { navigation } from "./docs-navigation.mjs";

const hrefs = html => [...html.matchAll(/href="([^"]*)"/g)].map(m => m[1]);

test("known task groups and unknown future guide preserve each link exactly once", () => {
  const guides = [
    ["new.html", "New guide"], ["cli-reference.html", "CLI reference"], ["summary.html", "Summary"],
    ["privacy.html", "Privacy"], ["oxiwatch.html", "Logs"], ["compatibility.html", "Compatibility"],
    ["releasing.html", "Releasing"],
  ];
  const html = navigation(guides);
  for (const group of ["Open a capture", "Investigate a symptom", "Automate a query", "Use logs and rules",
    "Check compatibility and performance", "Build and release", "More guides"]) {
    assert.ok(html.includes(`<h3>${group}</h3>`));
  }
  assert.deepEqual(hrefs(html).sort(), guides.map(([href]) => href).sort());
  assert.ok(html.indexOf("privacy.html") < html.indexOf("cli-reference.html"));
  assert.ok(html.indexOf("cli-reference.html") < html.indexOf("new.html"));
});

test("titles and URLs are escaped, and an unused group is not shown", () => {
  const html = navigation([['new&".html', '<script src="a">&</script>']]);
  assert.equal(html, '<h3>More guides</h3><ul>\n<li><a href="new&amp;&quot;.html">&lt;script src=&quot;a&quot;>&amp;&lt;/script></a></li>\n</ul>');
  assert.equal(navigation([]), "");
});
