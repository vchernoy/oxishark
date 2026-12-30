/**
 * Runs independent checks at the same time, four by default: the CI runner has four cores and a page
 * uses one of them. A check must have its own page and context. Give the longest checks first.
 */
export async function together(checks, count = 4) {
  const waiting = checks.values();
  await Promise.all(Array.from({ length: count }, async () => {
    for (const check of waiting) await check();
  }));
}
