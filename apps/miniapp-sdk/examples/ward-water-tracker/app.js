(function () {
  "use strict";
  var out = document.getElementById("out");
  window.addEventListener("message", function (ev) {
    if (ev.source !== window.parent) return;
    var m = ev.data;
    if (!m || m.id !== "geo-1") return;
    out.textContent = m.ok
      ? "Area: " + String(m.result && m.result.ward ? m.result.ward : "unknown")
      : "Blocked: " + String(m.error || "denied");
  });
  var btn = document.getElementById("btn-check");
  if (btn) {
    btn.addEventListener("click", function () {
      out.textContent = "Checking…";
      window.parent.postMessage({ id: "geo-1", method: "ward.get_coarse_geo", params: {} }, "*");
    });
  }
})();
