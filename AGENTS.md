# AGENTS.md — Khadamat 3.0 Release & Safety Rules

This file defines the mandatory **Test-First release workflow** for all contributors and AI coding agents working in `imadd4943-create/-khadamat-3.0-.github.io`.

> This workflow is mirrored in [CONTRIBUTING.md](./CONTRIBUTING.md). Keep both files in sync whenever rules change.

## 1. Branching Rule (Mandatory)

- **NEVER** commit or push directly to `main`.
- **NEVER** deploy straight to production Cloudflare (`khadamat-dz` / `khadamat-api`).
- Always create or switch to a `test` (or `test/<short-feature>`) branch from the latest `main` before making any edit.

## 2. Implementation & Protected Files

- Keep changes strictly minimal and scoped to the requested task.
- **NEVER** remove or modify the following protected files or values unless explicitly requested by the user:
  - `googleefafcf70d056f18d.html`
  - `pi-app-validation.txt`
  - `validation-key.txt`
  - Any pricing values
- **NEVER** commit secrets, API keys, bot tokens, PINs, or `?token=` query authentication.
- **NEVER** touch or push to the Pi Network repository (`imadd4943-create.github.io`).

## 3. Automated & Browser Verification (on `test` ONLY)

Before asking for merge approval, run all applicable checks on the `test` branch:

- **Syntax & integrity checks:**
  - `node --check` on JavaScript / Worker files (e.g., `worker/worker.js`, `sw.js`, and inline `<script>` blocks in `index.html`).
  - Valid JSON/XML checks for `manifest.json`, `sitemap.xml`, and inline JSON-LD `<script type="application/ld+json">` blocks.
  - Secret / PIN / `?token=` grep scan (never print secret values).
- **Guards, headers & compatibility:**
  - Verify double-load guard `window.__KD_UI_FIX__`.
  - Verify `_headers` security rules (HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, CSP).
  - Verify Cloudflare Workers compatibility (including `worker/worker.js` syntax/exports and binding references).
- **Browser verification (Chrome DevTools):**
  - Serve the `test` build locally (e.g. `http://127.0.0.1:8787/`) or on a Cloudflare preview deployment.
  - Confirm: HTTP `200`, zero console errors, RTL **and** LTR layout, dark **and** light mode, mobile viewport (no horizontal overflow), broken images = `0`, and working API/CORS behavior (read-only checks unless told otherwise).

## 4. Approval Gate (Stop Before `main`)

Before merging `test` into `main`, pushing to `origin/main`, or deploying to live Cloudflare production (`khadamat-dz` / `khadamat-api`), **STOP** and present a concise report containing:

1. **Branch name** and `git diff --stat` (plus `git status`).
2. **Pass/fail checklist** covering every check in Section 3.
3. **Warnings or trade-offs**, if any.
4. **Exact rollback command** to revert cleanly to `main`.

**WAIT** for explicit user approval before merging `test` into `main`, pushing to `origin/main`, or deploying to Cloudflare.
