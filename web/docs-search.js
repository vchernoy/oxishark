// Filter the existing links in place. Queries stay on this page.
(() => {
  const search = document.getElementById("topic-search");
  const input = document.getElementById("topic-query");
  const status = document.getElementById("topic-status");
  const shortFlag = /^-[A-Za-z0-9]$/;
  const groups = Array.from(document.querySelectorAll("main section"), section => ({
    section,
    title: section.querySelector("h2").textContent.toLowerCase(),
    alias: section.querySelector("p")?.textContent.toLowerCase() || "",
    entries: Array.from(section.querySelectorAll("li"), item => ({
      item, text: item.textContent.toLowerCase(),
      flags: Array.from(item.querySelectorAll("code"), code => code.textContent)
        .filter(term => shortFlag.test(term)),
    })),
  }));

  function filter() {
    // Short options are distinct tokens. For example, -t sets the clock
    // format and -T selects an output format.
    const term = input.value.trim();
    const short = shortFlag.test(term);
    const query = term.toLowerCase();
    let count = 0;
    for (const { section, title, alias, entries } of groups) {
      const wholeGuide = !short && (title.includes(query) || alias.includes(query));
      let visible = wholeGuide;
      for (const { item, text, flags } of entries) {
        item.hidden = short ? !flags.includes(term) : !wholeGuide && !text.includes(query);
        if (!item.hidden) visible = true;
      }
      section.hidden = !visible;
      if (visible) count++;
    }
    status.textContent = !query ? "" : count === 0 ? "No matches. Try another term or clear the search."
      : count === 1 ? "1 matching guide" : count + " matching guides";
  }

  input.addEventListener("input", filter);
  input.addEventListener("keydown", event => {
    if (event.key === "Escape" && !event.isComposing) {
      event.preventDefault();
      input.value = "";
      filter();
    }
  });
  filter();
  search.hidden = false;
})();
