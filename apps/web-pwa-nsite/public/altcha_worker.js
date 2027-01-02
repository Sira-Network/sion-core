// Same-origin ES module Web Worker for ALTCHA SHA-256 Proof-of-Work.
import { solveAltchaSync } from "./altcha_solver.js?v=46";

self.onmessage = (ev) => {
  try {
    const ch = ev.data && ev.data.ch;
    const solution = solveAltchaSync(ch);
    self.postMessage({ ok: true, solution });
  } catch (err) {
    self.postMessage({ ok: false, error: String((err && err.message) || err) });
  }
};
