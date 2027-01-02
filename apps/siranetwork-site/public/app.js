const $ = (id) => document.getElementById(id);

// Theme toggle (dark default, persisted locally)
function applyTheme(dark) {
  document.body.classList.toggle("theme-dark", dark);
  if (typeof updatePalette === "function") updatePalette();
  const btn = $("btn-theme");
  if (btn) btn.textContent = dark ? "Light" : "Dark";
}
let isDark = true;
try {
  const saved = localStorage.getItem("sira_site_theme");
  if (saved === "light") isDark = false;
} catch {}
applyTheme(isDark);
$("btn-theme")?.addEventListener("click", () => {
  isDark = !isDark;
  try { localStorage.setItem("sira_site_theme", isDark ? "dark" : "light"); } catch {}
  applyTheme(isDark);
  drawMeshFrame();
});

// Interactive Living Mesh Observatory Canvas
const canvas = $("mesh-canvas");
const ctx = canvas.getContext("2d");
const statsBadge = $("mesh-stats");
const motionBtn = $("btn-toggle-motion");
const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
let running = !prefersReduced;
let inViewport = true;
let rafId = null;
let pulseCount = 0;
const pointer = { x: -999, y: -999, active: false };
const nodes = [];
const ripples = [];
const NODE_COUNT = 42;

let cachedPalette = { primary: "#2563eb", accent: "#60a5fa", muted: "#9ca3af" };
let canvasW = 600;
let canvasH = 400;

function updatePalette() {
  const cs = getComputedStyle(document.body);
  cachedPalette = {
    primary: (cs.getPropertyValue("--accent-2") || "#2563eb").trim(),
    accent: (cs.getPropertyValue("--accent") || "#60a5fa").trim(),
    muted: (cs.getPropertyValue("--muted") || "#9ca3af").trim(),
  };
}

function getPalette() {
  return cachedPalette;
}

function resizeCanvas() {
  const rect = canvas.parentElement.getBoundingClientRect();
  canvasW = Math.max(1, rect.width);
  canvasH = Math.max(1, rect.height);
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  canvas.width = Math.max(1, Math.floor(canvasW * dpr));
  canvas.height = Math.max(1, Math.floor(canvasH * dpr));
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  if (nodes.length === 0) {
    for (let i = 0; i < NODE_COUNT; i++) {
      nodes.push({
        x: Math.random() * canvasW,
        y: Math.random() * canvasH,
        vx: (Math.random() - 0.5) * 0.45,
        vy: (Math.random() - 0.5) * 0.45,
        r: 2 + Math.random() * 2.5,
        layer: i % 3,
      });
    }
  }
}

function emitRipple(x, y) {
  ripples.push({ x, y, r: 6, alpha: 0.9 });
  pulseCount += 1;
  if (statsBadge) statsBadge.textContent = `${NODE_COUNT} nodes · ${pulseCount} pulses`;
}

function drawMeshFrame() {
  const w = canvasW;
  const h = canvasH;
  const pal = getPalette();
  ctx.clearRect(0, 0, w, h);

  const gx = pointer.active ? pointer.x : w * 0.72;
  const gy = pointer.active ? pointer.y : h * 0.34;
  const grad = ctx.createRadialGradient(gx, gy, 10, gx, gy, Math.max(w, h) * 0.48);
  grad.addColorStop(0, "rgba(96, 165, 250, 0.20)");
  grad.addColorStop(1, "rgba(96, 165, 250, 0)");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, w, h);

  if (running) {
    for (const n of nodes) {
      n.x += n.vx;
      n.y += n.vy;
      if (n.x < 0 || n.x > w) n.vx *= -1;
      if (n.y < 0 || n.y > h) n.vy *= -1;
    }
  }

  ctx.lineWidth = 1;
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const dx = nodes[i].x - nodes[j].x;
      const dy = nodes[i].y - nodes[j].y;
      const d2 = dx * dx + dy * dy;
      if (d2 < 14500) {
        const a = (1 - d2 / 14500) * 0.38;
        ctx.strokeStyle = `rgba(96,165,250,${a.toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(nodes[i].x, nodes[i].y);
        ctx.lineTo(nodes[j].x, nodes[j].y);
        ctx.stroke();
      }
    }
    if (pointer.active) {
      const dx = nodes[i].x - pointer.x;
      const dy = nodes[i].y - pointer.y;
      const d2 = dx * dx + dy * dy;
      if (d2 < 24000) {
        ctx.strokeStyle = `rgba(59,130,246,${((1 - d2 / 24000) * 0.65).toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(nodes[i].x, nodes[i].y);
        ctx.lineTo(pointer.x, pointer.y);
        ctx.stroke();
      }
    }
  }

  for (let i = ripples.length - 1; i >= 0; i--) {
    const rp = ripples[i];
    ctx.strokeStyle = `rgba(96,165,250,${rp.alpha.toFixed(2)})`;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
    ctx.stroke();
    if (running) {
      rp.r += 3.6;
      rp.alpha -= 0.018;
      if (rp.alpha <= 0) ripples.splice(i, 1);
    }
  }

  for (const n of nodes) {
    ctx.fillStyle = n.layer === 0 ? pal.primary : n.layer === 1 ? pal.accent : pal.muted;
    ctx.beginPath();
    ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
    ctx.fill();
  }
}

function loop() {
  drawMeshFrame();
  if (running && inViewport) rafId = requestAnimationFrame(loop);
  else rafId = null;
}

if (motionBtn) {
  motionBtn.textContent = running ? "Pause Motion" : "Play Motion";
  motionBtn.addEventListener("click", () => {
    running = !running;
    motionBtn.textContent = running ? "Pause Motion" : "Play Motion";
    if (running && !rafId) loop();
    else drawMeshFrame();
  });
}

canvas.addEventListener("pointermove", (e) => {
  const r = canvas.getBoundingClientRect();
  pointer.x = e.clientX - r.left;
  pointer.y = e.clientY - r.top;
  pointer.active = true;
  if (!running) drawMeshFrame();
});
canvas.addEventListener("pointerleave", () => { pointer.active = false; });
canvas.addEventListener("click", (e) => {
  const r = canvas.getBoundingClientRect();
  emitRipple(e.clientX - r.left, e.clientY - r.top);
  if (!running) drawMeshFrame();
});
$("btn-emit-pulse")?.addEventListener("click", () => {
  const r = canvas.getBoundingClientRect();
  emitRipple(r.width * (0.3 + Math.random() * 0.45), r.height * (0.25 + Math.random() * 0.5));
  if (!running) drawMeshFrame();
});
for (const card of document.querySelectorAll("[data-layer-pulse]")) {
  const pulse = () => {
    const idx = Number(card.dataset.layerPulse) || 0;
    const n = nodes.find((x) => x.layer === idx) || nodes[0];
    if (n) emitRipple(n.x, n.y);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };
  card.addEventListener("click", pulse);
  card.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pulse(); }
  });
}

const io = new IntersectionObserver((entries) => {
  inViewport = entries[0].isIntersecting;
  if (inViewport && running && !rafId) loop();
});
io.observe(canvas.parentElement);
window.addEventListener("resize", () => { resizeCanvas(); drawMeshFrame(); });
resizeCanvas();
drawMeshFrame();
if (running) loop();

// Scroll progress bar fallback
if (!(CSS.supports && CSS.supports("(animation-timeline: scroll()) and (animation-range: 0% 100%)"))) {
  const sp = $("scroll-progress");
  window.addEventListener("scroll", () => {
    const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    if (sp) sp.style.transform = `scaleX(${Math.min(1, window.scrollY / max).toFixed(3)})`;
  }, { passive: true });
}

// Pages CMS Content Hydration (strict DOM APIs — zero innerHTML)
let allPosts = [];
let activeTag = "All";

function openPostModal(post) {
  const dlg = $("post-dialog");
  if (!dlg) return;
  if ($("post-dialog-tag")) $("post-dialog-tag").textContent = post.tag || "Update";
  if ($("post-dialog-title")) $("post-dialog-title").textContent = post.title || "";
  if ($("post-dialog-date")) $("post-dialog-date").textContent = post.date || "";
  if ($("post-dialog-body")) $("post-dialog-body").textContent = post.body || post.summary || "";
  dlg.showModal?.();
}
$("btn-close-post")?.addEventListener("click", () => $("post-dialog")?.close?.());

function renderPosts() {
  const grid = $("blog-grid");
  if (!grid) return;
  grid.textContent = "";
  const filtered = allPosts.filter((p) => activeTag === "All" || p.tag === activeTag);
  if (filtered.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted-note";
    empty.textContent = "No posts in this category yet.";
    grid.appendChild(empty);
    return;
  }
  for (const p of filtered) {
    const card = document.createElement("article");
    card.className = "surface-card blog-card";
    const top = document.createElement("div");
    top.className = "blog-card-top";
    const badge = document.createElement("span");
    badge.className = "chip";
    badge.textContent = String(p.tag || "Community");
    const dt = document.createElement("span");
    dt.textContent = String(p.date || "");
    top.append(badge, dt);
    const h3 = document.createElement("h3");
    h3.textContent = String(p.title || "");
    const sum = document.createElement("p");
    sum.textContent = String(p.summary || "");
    const readBtn = document.createElement("button");
    readBtn.type = "button";
    readBtn.className = "blog-read-btn";
    readBtn.textContent = "Read article →";
    readBtn.addEventListener("click", () => openPostModal(p));
    card.append(top, h3, sum, readBtn);
    grid.appendChild(card);
  }
}

for (const btn of document.querySelectorAll("#blog-filters button")) {
  btn.addEventListener("click", () => {
    activeTag = btn.dataset.tag || "All";
    for (const b of document.querySelectorAll("#blog-filters button")) {
      b.classList.toggle("active", b === btn);
    }
    renderPosts();
  });
}

async function hydrateContent() {
  try {
    const resp = await fetch("/content.json", { cache: "no-store" });
    if (!resp.ok) return;
    const data = await resp.json();
    if (data?.site) {
      if (data.site.heroHeadline && $("hero-headline")) $("hero-headline").textContent = data.site.heroHeadline;
      if (data.site.heroSub && $("hero-sub")) $("hero-sub").textContent = data.site.heroSub;
      if (data.site.aboutTitle && $("about-title")) $("about-title").textContent = data.site.aboutTitle;
      if (data.site.aboutBody && $("about-body")) $("about-body").textContent = data.site.aboutBody;
      if (data.site.archTitle && $("arch-title")) $("arch-title").textContent = data.site.archTitle;
      if (data.site.installTitle && $("install-title")) $("install-title").textContent = data.site.installTitle;
      if (data.site.installSub && $("install-sub")) $("install-sub").textContent = data.site.installSub;
      if (Array.isArray(data.site.stats) && data.site.stats.length > 0 && $("stats-grid")) {
        const sg = $("stats-grid");
        sg.textContent = "";
        for (const s of data.site.stats.slice(0, 4)) {
          const box = document.createElement("div");
          box.className = "stat-card";
          const sm = document.createElement("small");
          sm.textContent = String(s.label || "");
          const st = document.createElement("strong");
          st.textContent = String(s.value || "");
          if (String(s.value || "").toLowerCase() === "zero") st.className = "accent-green";
          box.append(sm, st);
          sg.appendChild(box);
        }
      }
    }
    if (Array.isArray(data?.posts)) {
      allPosts = data.posts;
      renderPosts();
      openPostFromHash();
    }
  } catch {}
}

function openPostFromHash() {
  const m = String(window.location.hash || "").match(/^#post-([A-Za-z0-9_-]+)$/);
  if (!m) return;
  const target = allPosts.find((p) => String(p.slug || p.id || "") === m[1]);
  if (target) openPostModal(target);
}
window.addEventListener("hashchange", openPostFromHash);
updatePalette();
hydrateContent();
