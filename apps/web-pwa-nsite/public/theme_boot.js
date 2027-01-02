/* CSP-safe synchronous theme bootstrap — prevents flash of wrong scheme/palette before first paint. */
(function () {
  try {
    var rawScheme = localStorage.getItem("color-scheme");
    var scheme = rawScheme === "light" || rawScheme === "dark" ? rawScheme : "light dark";
    var rawPalette = localStorage.getItem("sion_palette_v1");
    var palette = rawPalette === "skyline" || rawPalette === "amethyst" ? rawPalette : "horizon";
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", scheme);
    var root = document.documentElement;
    root.dataset.themePalette = palette;
    root.dataset.colorScheme = scheme === "light dark" ? "system" : scheme;
  } catch (_e) {
    // Storage unavailable (private/restricted context): keep system defaults safely.
  }
})();
