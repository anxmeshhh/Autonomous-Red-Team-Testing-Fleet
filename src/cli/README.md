# src/cli

`redteam` — a thin HTTP client over `src/api/main.py`. No pipeline logic here; every command calls the API and renders the response.

## Install & run

```
pip install -e .
uvicorn src.api.main:app          # in one terminal
redteam scan 127.0.0.1            # in another
```

Requires a running server — the CLI talks to `http://localhost:8000` by default, override with `--api-url` or the `REDTEAM_API_URL` env var.

## Commands

- `redteam scan <target>` — runs a scan, streams every agent stage live (recon findings, planned tests, execute results, review), then prints a findings table. Exits **1** if any high/critical finding, **2** on connection/scan failure — built for CI use.
- `redteam reports list` / `redteam reports show <id>`
- `redteam allowlist list` / `add <host> [--note] [--expires YYYY-MM-DD]` / `remove <host>`

## Theme (`theme.py`)

Dark pink, but restrained — pink is used for **branding only** (title, section headers, labels), not smeared across severity indicators. Findings keep standard red/amber/blue severity colors because that's what makes a report scannable at a glance; matching user's explicit ask for "trustworthy, non-AI" rather than a flashy neon look.

## Windows encoding note

Every glyph in the CLI output is plain ASCII (`>`, `->`, `[OK]`, `--`), not Unicode arrows/bullets. Caught this the hard way: the first version used `▸ → ✓ • —` and crashed immediately on Windows' default console codepage (cp1252) with `UnicodeEncodeError`. Rich's own box-drawing (Panel/Table borders) already auto-degrades to ASCII on legacy Windows consoles — it was only the hand-written glyphs in this file that needed fixing.

## Packaging note

`pip install -e .` initially failed with `ModuleNotFoundError: No module named 'src'` — pyproject.toml had no `[build-system]` table, so setuptools guessed a conventional "src-layout" (where `src/` is a container, not a package) and put `src/` itself on `sys.path` instead of the project root. Since this codebase imports everything as `from src.x import y`, that's the opposite of what was needed. Fixed with an explicit `[build-system]` + `[tool.setuptools.packages.find] include = ["src*"]` in `pyproject.toml`.

## Status

- [x] `scan`, `reports list/show`, `allowlist list/add/remove` implemented
- [x] Verified live against a real running server: full pipeline stream, closed-loop rounds visible, exit codes correct
- [x] `pip install -e .` verified working end-to-end — `redteam` runs as a real global command
- [x] 4/4 CLI tests passing (real server in a background thread, not mocked), 55/55 overall

## How to test

```
python -m pytest tests/test_cli.py -v
```
