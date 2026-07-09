# frontend

Web dashboard — React + Vite, thin client over `src/api/main.py` (same principle as the CLI: no pipeline logic here, just calls the API and renders it).

## Run it

```
uvicorn src.api.main:app          # backend, in one terminal
cd frontend && npm install && npm run dev   # dashboard, in another
```

Opens on `http://localhost:5173`, talks to the backend at `http://localhost:8000` by default (override with `VITE_API_URL`).

## Pages (tabs, no router — `App.jsx`)

- **Scan** — trigger a scan, watch every agent stage stream in live via `EventSource` against `/scan/stream`, then a findings table + attack chains once done.
- **Reports** — browse past scans (`/reports`), open one for full detail.
- **Allowlist** — view/add/remove authorized targets (`/allowlist`).

## Theme (`theme.css`)

Same principle as the CLI (`src/cli/theme.py`): dark pink for branding only (header, tabs, buttons) — standard red/amber/blue for finding severities, so a report stays scannable rather than becoming a wash of pink.

## Verified live (real, not just code review)

Ran both servers, drove a headless Chromium against the dashboard (`chromium-cli` wasn't installed, used Playwright directly instead), and actually triggered a real scan through the UI:
- Scan tab: live stage-by-stage streaming rendered correctly, including the closed-loop second round.
- Final report table: real HIGH-severity Redis finding rendered with the correct badge color.
- Allowlist tab: real data from the backend (127.0.0.1 entry) displayed correctly.
- Zero browser console errors across all three tabs and a full scan run.

## Known limitations

- `npm audit` flags a moderate esbuild/Vite dev-server advisory (a malicious site could probe the local dev server while `npm run dev` is running). Fix requires a breaking Vite 8 upgrade — left as-is for now since it's dev-only, not a production build risk. Worth revisiting before shipping.
- No router — three tabs via local state is enough for now; add one (React Router) if this grows past a handful of views.
- No auth on the dashboard itself, matching the API's current state (see `src/api/README.md`).

## Status

- [x] All 3 views implemented and manually verified live end-to-end (real backend, real scan, real screenshots)
- [ ] No automated frontend tests yet (Playwright/Vitest) — verification so far is manual/one-off
