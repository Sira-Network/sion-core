(function () {
  "use strict";
  var out = document.getElementById("out");
  window.addEventListener("message", function (ev) {
    if (ev.source !== window.parent) return;
    var m = ev.data;
    if (!m || m.id !== "g1") return;
    out.textContent = m.ok
      ? " Area: " + String(m.result && m.result.ward ? m.result.ward : "unknown")
      : " Blocked";
  });
  var btn = document.getElementById("btn-check");
  if (btn) {
    btn.addEventListener("click", function () {
      window.parent.postMessage({ id: "g1", method: "ward.get_coarse_geo", params: {} }, "*");
    });
  }
})();
