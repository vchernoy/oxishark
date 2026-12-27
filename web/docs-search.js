// Filter the existing links in place. Queries stay on this page.
(() => {
  const search = document.getElementById("topic-search");
  const input = document.getElementById("topic-query");
  const status = document.getElementById("topic-status");
  const groups = Array.from(document.querySelectorAll("main section"), section => ({
    section,
    title: section.querySelector("h2").textContent.toLowerCase(),
    alias: section.querySelector("p")?.textContent.toLowerCase() || "",
    entries: Array.from(section.querySelectorAll("li"), item => ({
      item, text: item.textContent.toLowerCase(),
    })),
  }));

  function filter() {
    const query = input.value.trim().toLowerCase();
    let count = 0;
    for (const { section, title, alias, entries } of groups) {
      const wholeGuide = title.includes(query) || alias.includes(query);
      let visible = wholeGuide;
      for (const { item, text } of entries) {
        item.hidden = !wholeGuide && !text.includes(query);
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
