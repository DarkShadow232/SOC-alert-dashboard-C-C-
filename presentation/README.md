# Kestrel SOC — presentation

A self-contained, offline HTML slide deck for the CET322 *One Service, Four Ways* project.

- **15 slides**, fixed 1600×900 (16:9) stage that scales to any screen.
- **No network required** — no CDN, no web fonts, no external scripts. Screenshots and brand SVGs are bundled in `assets/`.
- **Presenter features** — speaker notes with an elapsed timer, slide overview, fullscreen, screenshot lightbox, hash-addressable slides, touch swipe and print-to-PDF styling.
- **Content is repo-faithful** — every metric and behaviour comes from `README.md`, `docs/` and the source tree (synthetic data only; no real secrets).

## Open it

Double-click `index.html`, or open it directly in a browser:

```bash
xdg-open presentation/index.html
```

If your browser restricts local files, serve the folder over loopback:

```bash
python3 -m http.server 8080 --directory presentation
# then visit http://localhost:8080/
```

A pre-exported PDF (15 pages, 16:9) is included as `kestrel-soc-presentation.pdf` for handouts or as a fallback if the live deck cannot be projected.

## Controls

| Key / gesture | Action |
| --- | --- |
| `→` / `Space` / `PageDown` | Next slide |
| `←` / `PageUp` | Previous slide |
| `Home` / `End` | First / last slide |
| `O` | Toggle slide overview (`←/→/↑/↓` to move, `Enter` or click to jump) |
| `S` or `N` | Toggle speaker notes drawer (with elapsed timer) |
| `F` | Toggle fullscreen |
| `Esc` | Close the top-most overlay (lightbox → overview → notes) |
| Click a screenshot | Open it full-size in the lightbox |
| Swipe left / right | Next / previous slide on touch screens |

On-screen controls: top-right **Notes / Overview / Fullscreen** buttons, bottom-right **‹ / ›** arrows, clickable progress dots, and the slide counter. Every slide is addressable directly, e.g. `index.html#slide-9`.

## Slide order (≈10–12 minutes)

1. Cover — Kestrel SOC, one service four ways
2. The problem — logs are plentiful, decisions are not
3. The product — one pane of glass for the analyst
4. Workflow — from alert to accountable decision
5. Detection — rules are content, not code (KST-001 YAML)
6. Architecture — one signal path, read-only boundary
7. Data plane — two detection sources, one triage queue
8. Security — designed like a multi-tenant service
9. One service, four ways — comparison at a glance
10. Stages 1 & 2 — native VM and Docker Compose
11. Stages 3 & 4 — Kubernetes standalone and hybrid
12. Evidence — latency, footprint, ingest, scaling
13. Quality & operations — tests, failure modes, day-2
14. Trade-offs & roadmap — what we chose, what's next
15. Close — signal over noise, Q&A

Speaker notes for each slide live in a `<template class="slide-notes">` inside that slide and appear in the `S` drawer. The timer shows elapsed time since the deck was opened and ticks while the drawer is open.

## Structure

```
presentation/
├── index.html                    # 15 slides, SVG sprite, chrome, overlays, notes
├── kestrel-soc-presentation.pdf  # pre-exported handout/backup
├── README.md
└── assets/
    ├── deck.css                  # theme, layout, overlays, lightbox, responsive, print
    ├── deck.js                   # navigation, overview, notes, fullscreen, lightbox, swipe
    ├── logo.svg / favicon.svg    # local brand marks (also inlined in the sprite)
    └── screenshots/              # product captures from the running demo stack
        ├── 02-overview.png
        ├── 03-alerts.png
        ├── 04-alert-detail.png
        ├── 05-agents.png
        └── 07-audit.png
```

## Editing notes

- **Add or reorder a slide** — each `<section class="slide" data-section="…" data-title="…" data-summary="…">` is self-contained. The overview grid, dots and counter are generated from these attributes, so new slides are picked up automatically. Include a `<template class="slide-notes">` for speaker notes.
- **Change the theme** — brand colours and typography tokens are CSS custom properties at the top of `assets/deck.css`.
- **Icons** — inline SVG sprite at the top of `index.html`; reference with `<svg class="ic"><use href="#i-name"/></svg>`.
- **Screenshots** — replace files in `assets/screenshots/` (same names) or point `src` at new ones. They are framed with `object-fit: cover` and open in the lightbox when given the `zoomable` class and `data-zoom-caption`.
- **Print / PDF** — `Ctrl/Cmd+P` with "Background graphics" enabled, or re-export headlessly:

  ```bash
  # from the repo root, using the dashboard venv's Playwright
  dashboard/.venv/bin/python - <<'PY'
  import asyncio, pathlib
  from playwright.async_api import async_playwright
  root = pathlib.Path("presentation").resolve()
  async def main():
      async with async_playwright() as p:
          b = await p.chromium.launch(executable_path="/usr/bin/chromium", args=["--no-sandbox"])
          page = await b.new_page(viewport={"width": 1600, "height": 900})
          await page.goto((root / "index.html").as_uri() + "#slide-1")
          await page.wait_for_timeout(1000)
          await page.pdf(path=str(root / "kestrel-soc-presentation.pdf"),
                         width="1600px", height="900px", print_background=True,
                         margin={"top": "0", "right": "0", "bottom": "0", "left": "0"},
                         prefer_css_page_size=True)
          await b.close()
  asyncio.run(main())
  PY
  ```

  Print styles force every slide visible, hide the deck chrome/overlays, and replace gradient-clipped titles with a solid brand colour to avoid a Chromium PDF rendering artifact.

## Sources of truth

Numbers shown on slides 3, 12 and 13 are drawn from `docs/05-measurements.md` (workstation caveat included on the slide); the architecture, failure modes, security model and demo script come from `docs/01-architecture.md`, `docs/04-security-model.md`, `docs/06-demo-script.md` and `docs/07-kubernetes.md`. If those docs change, update the corresponding slide text and re-run the deck before presenting.
