(function () {
  "use strict";
  const statusEl = document.getElementById("cb-status");
  const rawHash = window.location.hash ? window.location.hash.slice(1) : "";
  // Immediately scrub tokens from the address bar and browser history
  try {
    window.history.replaceState(null, "", "/auth/google/callback");
  } catch {}

  const params = new URLSearchParams(rawHash);
  const idToken = params.get("id_token") || "";
  const state = params.get("state") || "";
  const error = params.get("error") || "";

  const payload = {
    type: "sion:google-oidc-callback",
    id_token: idToken,
    state,
    error,
  };
  let delivered = false;
  if (window.opener && !window.opener.closed) {
    try {
      window.opener.postMessage(payload, window.location.origin);
      delivered = true;
    } catch {}
  } else if (typeof BroadcastChannel !== "undefined") {
    try {
      const bc = new BroadcastChannel("sion_google_oidc_v1");
      bc.postMessage(payload);
      bc.close();
      delivered = true;
    } catch {}
  }
  if (delivered) {
    try {
      window.close();
    } catch {}
    return;
  }

  if (statusEl) {
    statusEl.textContent = error
      ? "Google sign-in was cancelled. Return to SiON and try again."
      : "Sign-in received. Return to the SiON tab to finish.";
  }
})();
