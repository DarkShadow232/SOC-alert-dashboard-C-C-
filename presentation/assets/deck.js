/* ==========================================================================
   Kestrel SOC — presentation controller
   No dependencies. Routing, keyboard/touch navigation, overview, speaker
   notes with elapsed timer, fullscreen, screenshot lightbox, responsive stage.
   ========================================================================== */
(() => {
  'use strict';

  const STAGE_W = 1600;
  const STAGE_H = 900;

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const stage = $('#stage');
  const slides = $$('.slide', stage);
  const total = slides.length;

  const dotsWrap = $('#dots');
  const counter = $('#counter');
  const progressBar = $('#progress-bar');
  const btnPrev = $('#btn-prev');
  const btnNext = $('#btn-next');
  const btnNotes = $('#btn-notes');
  const btnOverview = $('#btn-overview');
  const btnFullscreen = $('#btn-fullscreen');

  const overview = $('#overview');
  const overviewGrid = $('#overview-grid');
  const notesDrawer = $('#notes-drawer');
  const notesTitle = $('#notes-title');
  const notesBody = $('#notes-body');
  const notesTimer = $('#notes-timer');
  const lightbox = $('#lightbox');
  const lightboxImg = $('#lightbox-img');
  const lightboxCap = $('#lightbox-cap');

  let current = 0;
  let overviewOpen = false;
  let notesOpen = false;
  let lightboxOpen = false;
  let lastFocus = null;

  const pad2 = (n) => String(n).padStart(2, '0');

  /* ------------------------------ responsive stage ------------------------ */
  function fitStage() {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const scale = Math.min(vw / STAGE_W, vh / STAGE_H);
    stage.style.setProperty('--scale', String(scale));
  }
  window.addEventListener('resize', fitStage);
  window.addEventListener('orientationchange', fitStage);
  fitStage();

  /* ------------------------------- slide chrome --------------------------- */
  const titles = slides.map((s) => s.dataset.title || '');
  const sections = slides.map((s) => s.dataset.section || '');
  const summaries = slides.map((s) => s.dataset.summary || '');

  // Navigation dots
  const dots = slides.map((s, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'dot';
    b.setAttribute('aria-label', `Go to slide ${i + 1}: ${titles[i]}`);
    b.title = `${pad2(i + 1)} · ${titles[i]}`;
    b.addEventListener('click', () => goTo(i + 1));
    dotsWrap.appendChild(b);
    return b;
  });

  // Overview grid
  const overviewItems = slides.map((s, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ov-item';
    b.dataset.index = String(i);
    b.innerHTML =
      `<span class="ov-num">${pad2(i + 1)}</span>` +
      `<span class="ov-text">` +
        `<span class="ov-sec">${escapeHtml(sections[i])}</span>` +
        `<strong>${escapeHtml(titles[i])}</strong>` +
        `<em>${escapeHtml(summaries[i])}</em>` +
      `</span>`;
    b.addEventListener('click', () => {
      goTo(i + 1);
      closeOverview();
    });
    overviewGrid.appendChild(b);
    return b;
  });

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
  }

  /* --------------------------------- notes -------------------------------- */
  function notesFor(index) {
    const tpl = $('template.slide-notes', slides[index]);
    if (!tpl) {
      const p = document.createElement('p');
      p.textContent = 'No speaker notes for this slide.';
      return p;
    }
    return tpl.content.cloneNode(true);
  }

  function renderNotes(index) {
    notesTitle.textContent = `${pad2(index + 1)} · ${titles[index]}`;
    notesBody.replaceChildren(notesFor(index));
    notesBody.scrollTop = 0;
  }

  function setNotes(open) {
    notesOpen = open;
    notesDrawer.classList.toggle('open', open);
    notesDrawer.setAttribute('aria-hidden', String(!open));
    btnNotes.classList.toggle('is-on', open);
    btnNotes.setAttribute('aria-pressed', String(open));
    if (open) {
      renderNotes(current);
      if (!timerId) startTimer();
    }
  }

  /* ------------------------------ timer (elapsed) ------------------------- */
  let startedAt = Date.now();
  let timerId = null;

  function formatElapsed(ms) {
    const totalSec = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(totalSec / 3600);
    const m = Math.floor((totalSec % 3600) / 60);
    const s = totalSec % 60;
    return h > 0 ? `${h}:${pad2(m)}:${pad2(s)}` : `${pad2(m)}:${pad2(s)}`;
  }

  function tickTimer() {
    notesTimer.textContent = formatElapsed(Date.now() - startedAt);
  }

  function startTimer() {
    tickTimer();
    timerId = window.setInterval(tickTimer, 1000);
  }

  /* ------------------------------- navigation ----------------------------- */
  function parseHash() {
    const m = /^#slide-(\d+)$/.exec(window.location.hash);
    if (!m) return 0;
    const n = parseInt(m[1], 10);
    if (!Number.isFinite(n) || n < 1 || n > total) return 0;
    return n - 1;
  }

  function render(index) {
    slides.forEach((s, i) => {
      const active = i === index;
      s.classList.toggle('active', active);
      s.setAttribute('aria-hidden', String(!active));
    });
    dots.forEach((d, i) => {
      d.classList.toggle('active', i === index);
      d.classList.toggle('done', i < index);
      if (i === index) d.setAttribute('aria-current', 'true');
      else d.removeAttribute('aria-current');
    });
    overviewItems.forEach((it, i) => it.classList.toggle('current', i === index));

    counter.innerHTML = `<b>${pad2(index + 1)}</b> / ${total}`;
    progressBar.style.width = `${((index + 1) / total) * 100}%`;

    btnPrev.disabled = index === 0;
    btnNext.disabled = index === total - 1;
    btnPrev.setAttribute('aria-disabled', String(index === 0));
    btnNext.setAttribute('aria-disabled', String(index === total - 1));

    if (notesOpen) renderNotes(index);
  }

  function goTo(n, { updateHash = true } = {}) {
    const index = Math.min(total, Math.max(1, n)) - 1;
    current = index;
    render(index);
    if (updateHash && window.location.hash !== `#slide-${index + 1}`) {
      try {
        history.replaceState(null, '', `#slide-${index + 1}`);
      } catch (_) {
        window.location.hash = `#slide-${index + 1}`;
      }
    }
  }

  const next = () => { if (current < total - 1) goTo(current + 2); };
  const prev = () => { if (current > 0) goTo(current); };
  const first = () => goTo(1);
  const last = () => goTo(total);

  btnNext.addEventListener('click', next);
  btnPrev.addEventListener('click', prev);

  window.addEventListener('hashchange', () => {
    const idx = parseHash();
    if (idx !== current) {
      current = idx;
      render(idx);
    }
  });

  /* -------------------------------- overview ------------------------------ */
  function openOverview() {
    if (overviewOpen) return;
    overviewOpen = true;
    lastFocus = document.activeElement;
    overview.classList.add('open');
    overview.setAttribute('aria-hidden', 'false');
    overviewGrid.scrollLeft = 0;
    btnOverview.classList.add('is-on');
    btnOverview.setAttribute('aria-pressed', 'true');
    const target = overviewItems[current] || overviewItems[0];
    if (target) target.focus({ preventScroll: false });
    const cur = overviewGrid.querySelector('.ov-item.current');
    if (cur && cur.scrollIntoView) cur.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }

  function closeOverview() {
    if (!overviewOpen) return;
    overviewOpen = false;
    overview.classList.remove('open');
    overview.setAttribute('aria-hidden', 'true');
    btnOverview.classList.remove('is-on');
    btnOverview.setAttribute('aria-pressed', 'false');
    restoreFocus();
  }

  btnOverview.addEventListener('click', () => (overviewOpen ? closeOverview() : openOverview()));
  $$('[data-close-overview]', overview).forEach((b) => b.addEventListener('click', closeOverview));
  overview.addEventListener('click', (e) => {
    if (e.target === overview) closeOverview();
  });

  /* ------------------------------ notes buttons --------------------------- */
  btnNotes.addEventListener('click', () => setNotes(!notesOpen));
  $('#btn-notes-close').addEventListener('click', () => setNotes(false));

  /* ------------------------------- fullscreen ----------------------------- */
  function fullscreenElement() {
    return document.fullscreenElement || document.webkitFullscreenElement || null;
  }

  function syncFullscreenButton() {
    const on = Boolean(fullscreenElement());
    btnFullscreen.classList.toggle('is-on', on);
    btnFullscreen.setAttribute('aria-pressed', String(on));
  }

  function toggleFullscreen() {
    const el = document.documentElement;
    if (!fullscreenElement()) {
      const req = el.requestFullscreen || el.webkitRequestFullscreen;
      if (req) {
        Promise.resolve(req.call(el)).catch(() => {});
      }
    } else {
      const exit = document.exitFullscreen || document.webkitExitFullscreen;
      if (exit) Promise.resolve(exit.call(document)).catch(() => {});
    }
  }

  btnFullscreen.addEventListener('click', toggleFullscreen);
  document.addEventListener('fullscreenchange', syncFullscreenButton);
  document.addEventListener('webkitfullscreenchange', syncFullscreenButton);

  /* -------------------------------- lightbox ------------------------------ */
  function openLightbox(img) {
    if (!img) return;
    lightboxOpen = true;
    lastFocus = document.activeElement;
    lightboxImg.src = img.currentSrc || img.src;
    lightboxImg.alt = img.alt || '';
    lightboxCap.textContent = img.dataset.zoomCaption || img.alt || '';
    lightbox.classList.add('open');
    lightbox.setAttribute('aria-hidden', 'false');
    $('#lightbox-close').focus();
  }

  function closeLightbox() {
    if (!lightboxOpen) return;
    lightboxOpen = false;
    lightbox.classList.remove('open');
    lightbox.setAttribute('aria-hidden', 'true');
    lightboxImg.removeAttribute('src');
    restoreFocus();
  }

  $('#lightbox-close').addEventListener('click', closeLightbox);
  lightbox.addEventListener('click', (e) => {
    if (e.target === lightbox) closeLightbox();
  });

  $$('.zoomable').forEach((img) => {
    img.setAttribute('tabindex', '0');
    img.setAttribute('role', 'button');
    img.setAttribute('aria-label', `Zoom screenshot: ${img.alt || 'screenshot'}`);
    img.addEventListener('click', () => openLightbox(img));
    img.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openLightbox(img);
      }
    });
  });

  function restoreFocus() {
    if (lastFocus && typeof lastFocus.focus === 'function' && document.contains(lastFocus)) {
      lastFocus.focus({ preventScroll: true });
    }
    lastFocus = null;
  }

  /* --------------------------------- keyboard ----------------------------- */
  function isTypingTarget(el) {
    if (!el) return false;
    const tag = el.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
  }

  document.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
    if (isTypingTarget(e.target)) return;

    const key = e.key;

    // Escape closes top-most layer
    if (key === 'Escape') {
      if (lightboxOpen) { e.preventDefault(); closeLightbox(); return; }
      if (overviewOpen) { e.preventDefault(); closeOverview(); return; }
      if (notesOpen) { e.preventDefault(); setNotes(false); return; }
      return;
    }

    // While a modal overlay is open, only its own shortcuts apply
    if (lightboxOpen) {
      return;
    }
    if (overviewOpen) {
      if (key === 'o' || key === 'O') {
        e.preventDefault();
        closeOverview();
        return;
      }
      if (key === 'ArrowRight' || key === 'ArrowDown' || key === 'ArrowLeft' || key === 'ArrowUp') {
        e.preventDefault();
        const items = overviewItems;
        const focused = document.activeElement && document.activeElement.closest
          ? document.activeElement.closest('.ov-item')
          : null;
        let idx = focused ? Number(focused.dataset.index) : current;
        if (key === 'ArrowRight' || key === 'ArrowDown') idx = Math.min(items.length - 1, idx + 1);
        else idx = Math.max(0, idx - 1);
        items[idx].focus();
        if (items[idx].scrollIntoView) items[idx].scrollIntoView({ block: 'nearest' });
      }
      if (key === 'Enter' || key === ' ') {
        const focused = document.activeElement && document.activeElement.closest
          ? document.activeElement.closest('.ov-item')
          : null;
        if (focused) {
          e.preventDefault();
          focused.click();
        }
      }
      return;
    }

    switch (key) {
      case 'ArrowRight':
      case 'ArrowDown':
      case 'PageDown':
        e.preventDefault();
        next();
        break;
      case ' ':
      case 'Spacebar':
        e.preventDefault();
        if (e.shiftKey) prev(); else next();
        break;
      case 'ArrowLeft':
      case 'ArrowUp':
      case 'PageUp':
        e.preventDefault();
        prev();
        break;
      case 'Home':
        e.preventDefault();
        first();
        break;
      case 'End':
        e.preventDefault();
        last();
        break;
      case 'o':
      case 'O':
        e.preventDefault();
        openOverview();
        break;
      case 's':
      case 'S':
      case 'n':
      case 'N':
        e.preventDefault();
        setNotes(!notesOpen);
        break;
      case 'f':
      case 'F':
        e.preventDefault();
        toggleFullscreen();
        break;
      default:
        break;
    }
  });

  /* ---------------------------------- touch ------------------------------- */
  const viewport = $('#viewport');
  let touchStartX = 0;
  let touchStartY = 0;
  let touchStartTime = 0;
  let trackingTouch = false;

  viewport.addEventListener('touchstart', (e) => {
    if (e.touches.length !== 1) { trackingTouch = false; return; }
    if (e.target.closest('.overlay, .notes-drawer')) { trackingTouch = false; return; }
    const t = e.touches[0];
    touchStartX = t.clientX;
    touchStartY = t.clientY;
    touchStartTime = Date.now();
    trackingTouch = true;
  }, { passive: true });

  viewport.addEventListener('touchend', (e) => {
    if (!trackingTouch) return;
    trackingTouch = false;
    if (overviewOpen || lightboxOpen) return;
    const t = e.changedTouches && e.changedTouches[0];
    if (!t) return;
    const dx = t.clientX - touchStartX;
    const dy = t.clientY - touchStartY;
    const elapsed = Date.now() - touchStartTime;
    if (elapsed > 900) return;
    if (Math.abs(dx) < 55 || Math.abs(dx) < Math.abs(dy) * 1.4) return;
    if (dx < 0) next(); else prev();
  }, { passive: true });

  /* ---------------------------------- init -------------------------------- */
  const initial = parseHash();
  current = initial;
  render(initial);

  // Keep the stage centered if the viewport changes while an overlay is open.
  window.addEventListener('resize', () => {
    fitStage();
    if (notesOpen) tickTimer();
  });

  // Reflect fullscreen state if the browser leaves fullscreen via its own UI.
  syncFullscreenButton();
})();
