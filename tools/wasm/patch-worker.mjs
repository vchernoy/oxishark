// Prefix the worker before the app creates its blob URL. No production test hooks.
export async function patchWorker(page, patch) {
  await page.addInitScript((source) => {
    const create = URL.createObjectURL;
    URL.createObjectURL = (blob) => create.call(URL, blob.type === "text/javascript"
      ? new Blob([source, "\n", blob], { type: blob.type }) : blob);
  }, patch);
}
