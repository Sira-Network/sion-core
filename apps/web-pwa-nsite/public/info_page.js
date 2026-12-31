/**
 * Shared theme & accessibility sync for About, Blog, and Help pages (`info_page.js`).
 * Reads and updates the exact same `sion_web_v3_prefs` key as the main SiON app.
 * Strict CSP `'self'` compliant — zero inline scripts.
 */
const PREFS_KEY = "sion_web_v3_prefs";

function loadPrefs() {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    return raw ? JSON.parse(raw) : { dark: true, senior: false };
  } catch {
    return { dark: true, senior: false };
  }
}

function savePrefs(p) {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify(p));
  } catch {}
}

function apply(p) {
  const isDark = p.dark !== false;
  document.body.classList.toggle("theme-dark", isDark);
  document.body.classList.toggle("theme-light", !isDark);
  document.body.classList.toggle("senior-mode", Boolean(p.senior));
  const themeBtn = document.getElementById("btn-info-theme");
  if (themeBtn) {
    themeBtn.textContent = isDark ? "Light" : "Dark";
    themeBtn.setAttribute("aria-pressed", String(isDark));
  }
  const aaBtn = document.getElementById("btn-info-aa");
  if (aaBtn) {
    aaBtn.setAttribute("aria-pressed", String(Boolean(p.senior)));
  }
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute("content", isDark ? "#0b0f17" : "#f4f7fb");
}

const prefs = loadPrefs();
apply(prefs);

document.getElementById("btn-info-theme")?.addEventListener("click", () => {
  prefs.dark = !(prefs.dark !== false);
  savePrefs(prefs);
  apply(prefs);
});
document.getElementById("btn-info-aa")?.addEventListener("click", () => {
  prefs.senior = !prefs.senior;
  savePrefs(prefs);
  apply(prefs);
});
