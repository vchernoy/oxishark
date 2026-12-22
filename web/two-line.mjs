// Two-line packet rows for narrow screens (#698). At phone width the Summary layout draws each frame as
//   No. · Time · Protocol · Source → Destination
//   Info
// so the row fits the screen without a sideways scroll. The table stays a virtual list of equal rows; only the
// row height doubles. Other layouts keep the wide table (it scrolls sideways inside the packet list).
import { headings } from "./summary.mjs";

export const NARROW = "(max-width: 620px)";

// Columns on the first line with a width of their own: No., Time and Protocol (indices into `headings`).
const FIXED = [0, 1, 4];
const MAX_CH = 24;

export function twoLineRows(grid) {
  let on = false;
  let ch = [];
  const reset = () => {
    ch = FIXED.map((i) => headings[i].length);
    FIXED.forEach((i, k) => grid.style.setProperty(`--c${i}`, `${ch[k]}ch`));
  };
  reset();
  return {
    get on() { return on; },
    set(value) {
      if (value === on) return false;
      on = value;
      grid.classList.toggle("two-line", on);
      reset();
      return true;
    },
    reset,
    // Grow the fixed columns to the widest value drawn so far, so that the columns line up from row to row and
    // a value is never cut. They never shrink while a capture is open, so scrolling does not make them jump.
    measure(values) {
      if (!on || !values) return;
      FIXED.forEach((i, k) => {
        const n = Math.min(MAX_CH, String(values[i] ?? "").length);
        if (n > ch[k]) {
          ch[k] = n;
          grid.style.setProperty(`--c${i}`, `${n}ch`);
        }
      });
    },
  };
}
