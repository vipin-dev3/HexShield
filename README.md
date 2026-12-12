# HexShield // Cyber Spam & Phishing Intelligence Suite

**HexShield** is a modular, client-side cyber threat intelligence console for detecting **SMS smishing, phishing emails (`.eml`), malicious/lookalike URLs, and QR code (quishing) lures** with explainable forensic signals, batch triage, local scan history, and multi-theme support.

---

## Core Modules

- **Link Safety Guard** — Paste any URL to receive an immediate `SAFE LINK` / `CAUTION` / `UNSAFE LINK` verdict, 6-point safety checklist, and optional live DNS-over-HTTPS (`dns.google`) + RDAP domain age (`rdap.org`) verification.
- **Message & EML Inspector** — Analyze SMS/chat messages and emails, upload `.eml` files or raw RFC-5322 headers, and inspect `SPF`, `DKIM`, `DMARC`, `Reply-To`, and `Return-Path` alignment.
- **QR Quishing Lab** — Decode QR code images or clipboard screenshots offline via `jsqr` without auto-opening untrusted links.
- **Batch Triage Center** — Scan multi-line payloads or `.txt` / `.csv` uploads, filter by verdict, and export results as `.json` or `.csv`.
- **Policy & Rules Studio** — Manage trusted Allowlist rules (`domain`, `sender`, `keyword`), author custom `keyword` / `regex` / `domain` detection rules, tune category weight multipliers, and import/export `.json` rulepacks.
- **Scan Log & Intel Hub** — Searchable `localStorage` scan history, optional BYOK threat-intel connectors (Google Safe Browsing, VirusTotal, URLhaus), Incident Markdown & STIX 2.1 IOC exports, plus a companion Bookmarklet and Chrome/Edge Manifest V3 extension (`extension/`).

## Built-In Scoring Engine

- **Hybrid Heuristic + Statistical Engine (`src/engine/spamAnalyzer.ts`)**:
  - Client-side **Multinomial Naive Bayes + TF-IDF** classifier with real-time **Train Safe / Train Spam** calibration.
  - **URL & Domain Forensics**: IP host detection, RFC 3492 Punycode (`xn--`) decoding, Cyrillic/Greek Unicode homoglyph skeleton analysis, brand impersonation checks, URL shorteners, high-risk TLDs, open-redirect params, and non-navigable `hxxp://` defanging.

## Themes

Switch themes anytime from the top header (defaults to **Arctic Daylight**):
- **Arctic Daylight** (Clean Enterprise Light — Default)
- **Cyber Ops** (Obsidian & Electric Cyan)
- **Midnight Matrix** (Noir Terminal & Phosphor Emerald)
- **Crimson SOC** (Tactical Slate & Ember Pulse)

---

## Local Setup

```bash
npm install
npm run dev
```

### Scripts

- `npm run dev` — Start local Vite development server
- `npm test` — Run Vitest unit test suite
- `npm run build` — Type-check (`tsc -b`) and build production bundle (`dist/`)
- `npm run preview` — Preview production build locally

## Browser Companion Extension

1. Start HexShield locally (`npm run dev`).
2. Open `chrome://extensions` or `edge://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
