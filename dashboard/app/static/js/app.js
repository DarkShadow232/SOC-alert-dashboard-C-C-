/* Kestrel SOC - UI behaviour (vanilla JS, no dependencies) */
(() => {
  "use strict";

  const root = document.documentElement;
  const store = {
    get(key, fallback = null) {
      try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; }
    },
    set(key, value) {
      try { localStorage.setItem(key, value); } catch { /* private mode */ }
    },
  };

  /* ---------------------------------------------------------------- theme */
  const savedTheme = store.get("kestrel-theme");
  if (savedTheme === "light" || savedTheme === "dark") root.dataset.theme = savedTheme;

  const themeButton = document.querySelector("[data-theme-toggle]");
  themeButton?.addEventListener("click", () => {
    const next = root.dataset.theme === "light" ? "dark" : "light";
    root.dataset.theme = next;
    store.set("kestrel-theme", next);
    themeButton.setAttribute("aria-label", `Switch to ${next === "light" ? "dark" : "light"} theme`);
    window.dispatchEvent(new CustomEvent("kestrel:theme", { detail: next }));
  });

  /* ------------------------------------------------------------ mobile nav */
  const menuButton = document.querySelector("[data-nav-toggle]");
  menuButton?.addEventListener("click", () => document.body.classList.toggle("nav-open"));
  document.querySelectorAll(".sidebar a").forEach((link) => {
    link.addEventListener("click", () => document.body.classList.remove("nav-open"));
  });

  /* ---------------------------------------------------------------- toast */
  const stack = document.querySelector(".toast-stack");
  function toast(title, message, tone = "info") {
    if (!stack) return;
    const element = document.createElement("div");
    element.className = "toast";
    element.innerHTML = `
      <svg class="icon" aria-hidden="true"><use href="#i-${
        tone === "critical" ? "alert" : tone === "success" ? "check" : "shield"
      }"></use></svg>
      <div><strong></strong><div class="muted"></div></div>`;
    element.querySelector("strong").textContent = title;
    element.querySelector(".muted").textContent = message || "";
    stack.appendChild(element);
    setTimeout(() => {
      element.style.opacity = "0";
      element.style.transition = "opacity .25s";
      setTimeout(() => element.remove(), 260);
    }, 6000);
  }
  window.kestrelToast = toast;

  /* ----------------------------------------------------------- copy buttons */
  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const value = button.getAttribute("data-copy");
      try {
        await navigator.clipboard.writeText(value);
        toast("Copied", "Value placed on your clipboard.", "success");
      } catch {
        const area = document.createElement("textarea");
        area.value = value;
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        area.remove();
        toast("Copied", "Value placed on your clipboard.", "success");
      }
    });
  });

  /* --------------------------------------------------------- relative time */
  function relative(iso) {
    const stamp = Date.parse(iso);
    if (Number.isNaN(stamp)) return "—";
    const seconds = Math.max(0, Math.round((Date.now() - stamp) / 1000));
    if (seconds < 60) return `${seconds}s ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    return `${Math.floor(seconds / 86400)}d ago`;
  }
  function refreshRelativeTimes() {
    document.querySelectorAll("[data-ts]").forEach((node) => {
      node.textContent = relative(node.getAttribute("data-ts"));
    });
  }
  refreshRelativeTimes();
  setInterval(refreshRelativeTimes, 30000);

  /* ------------------------------------------------------------ auto filter */
  document.querySelectorAll("[data-autofilter]").forEach((field) => {
    field.addEventListener("change", () => field.form?.requestSubmit());
  });

  /* --------------------------------------------------------------- confirms */
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.getAttribute("data-confirm"))) event.preventDefault();
    });
  });

  /* ------------------------------------------------------------- row links */
  document.querySelectorAll("[data-href]").forEach((row) => {
    row.addEventListener("click", (event) => {
      if (event.target.closest("a, button, input, select, textarea, label")) return;
      window.location.href = row.getAttribute("data-href");
    });
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter") window.location.href = row.getAttribute("data-href");
    });
  });

  /* --------------------------------------------------------------- hotkeys */
  document.addEventListener("keydown", (event) => {
    if (event.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
      const search = document.querySelector("[data-search-input]");
      if (search) {
        event.preventDefault();
        search.focus();
      }
    }
  });

  /* ------------------------------------------------------------ live stream */
  const badge = document.querySelector("[data-alert-badge]");
  const banner = document.querySelector("[data-live-banner]");
  let unseen = 0;
  let liveWanted = document.body.dataset.live === "true";

  async function startStream() {
    if (!liveWanted || !window.EventSource) return;
    const source = new EventSource("/api/v1/alerts/stream");
    const dot = document.querySelector("[data-live-dot]");
    source.addEventListener("open", () => dot?.classList.remove("off"));
    source.addEventListener("error", () => dot?.classList.add("off"));
    source.addEventListener("alerts", (event) => {
      let payload;
      try { payload = JSON.parse(event.data); } catch { return; }
      const alerts = payload.alerts || [];
      if (!alerts.length) return;
      unseen += alerts.length;
      if (badge) {
        badge.textContent = String(Number(badge.textContent || 0) + alerts.length);
        badge.classList.remove("hidden");
      }
      const top = alerts[0];
      toast(
        `${top.severity.toUpperCase()} · ${top.rule_name}`,
        `${top.src_ip || "unknown source"} · ${alerts.length} new alert${alerts.length > 1 ? "s" : ""}`,
        top.severity === "critical" || top.severity === "high" ? "critical" : "info",
      );
      if (banner) {
        banner.classList.add("show");
        const count = banner.querySelector("[data-live-count]");
        if (count) count.textContent = String(unseen);
      }
      if (document.hidden) {
        document.title = `(${unseen}) ${document.title.replace(/^\(\d+\)\s*/, "")}`;
      }
    });
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      document.title = document.title.replace(/^\(\d+\)\s*/, "");
      unseen = 0;
      banner?.classList.remove("show");
    }
  });

  startStream();

  /* --------------------------------------------------------- refresh action */
  document.querySelectorAll("[data-refresh]").forEach((button) => {
    button.addEventListener("click", () => window.location.reload());
  });
})();
