# HexShield

[![CI](https://github.com/vipin-dev3/HexShield/actions/workflows/ci.yml/badge.svg)](https://github.com/vipin-dev3/HexShield/actions/workflows/ci.yml)
[![Release](https://github.com/vipin-dev3/HexShield/actions/workflows/release.yml/badge.svg)](https://github.com/vipin-dev3/HexShield/actions/workflows/release.yml)
![Version](https://img.shields.io/badge/version-0.1.0-0284c7)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**A client-side cyber threat intelligence console for detecting SMS smishing, phishing emails (`.eml`), malicious URLs, and QR code (quishing) lures with explainable forensic signals.**

---

## 1. What Does It Do?

Phishing, smishing, lookalike Punycode domains, and QR-based ("quishing") scams routinely bypass basic filters while exposing sensitive payloads if pasted into untrusted third-party web scanners. **HexShield** runs 100% locally in your browser so security analysts, IT helpdesks, and everyday users can inspect suspicious links, messages, `.eml` headers, and QR screenshots safely—without ever auto-opening a link or transmitting private messages to an external server.

![HexShield Message and EML Inspector in Arctic Daylight theme](docs/screenshots/01-message-eml-arctic.png)

<details>
<summary>More Module Screenshots (Link Safety Guard &amp; QR Quishing Lab in Cyber Ops theme)</summary>

| Link Safety Guard (Arctic Daylight) | QR Quishing Lab (Cyber Ops) |
| --- | --- |
| ![Link Safety Guard](docs/screenshots/02-link-safety-guard.png) | ![QR Quishing Lab](docs/screenshots/03-qr-quishing-cyber-ops.png) |

</details>

### Key Features

- **Link Safety Guard:** Paste any URL for an immediate `SAFE LINK` / `CAUTION` / `UNSAFE LINK` verdict, 6-point safety checklist, verified official domain recognition, dangerous URI scheme checks (`javascript:`, `data:`), and opt-in live RDAP + DNS-over-HTTPS verification.
- **Message & `.eml` Inspector:** Analyze SMS/chat texts or upload `.eml` files / raw RFC-5322 headers (`SPF`, `DKIM`, `DMARC`, `Reply-To` vs `From`, `Return-Path`, `Received` hops) with interactive highlighted tokens.
- **QR Quishing Lab:** Decode QR images or clipboard screenshots offline via `jsqr` without navigating to the embedded URL.
- **Batch Triage Center:** Scan multi-line text or `.txt` / `.csv` queues, filter by verdict, and export `.json` / `.csv` reports.
- **Policy & Rules Studio:** Manage `localStorage`-persisted Allowlist policies, custom `keyword` / `regex` / `domain` detection rules, category weight multipliers, and shareable JSON rulepacks.
- **Trainable Statistical Classifier & Safe Exports:** Calibrate the built-in Naive Bayes + TF-IDF model live (`Safe` / `Spam`), copy defanged (`hxxp://` / `[.]`) Incident Markdown, or download STIX 2.1 IOC bundles.
- **Multi-Theme Console & Companion Extension:** Switch between **Arctic Daylight** (default), **Cyber Ops**, **Midnight Matrix**, and **Crimson SOC**, or use the Manifest V3 Chrome/Edge context-menu companion in `extension/`.

---

## 2. How Does It Work?

HexShield combines deterministic parsing and heuristic rules with an incremental statistical classifier entirely inside the browser:

```mermaid
flowchart TD
  A["Input Channels: URL / SMS / .EML / QR Image / Batch"] --> B["Parsers & Normalizers"]
  B --> B1["emlParser: SPF, DKIM, DMARC, Alignment"]
  B --> B2["homoglyphDetector: RFC 3492 Punycode & Confusables"]
  B --> B3["jsQR Decoder & URL Extractor"]
  B1 & B2 & B3 --> C["Hybrid Scoring Engine (spamAnalyzer.ts)"]
  C --> C1["Lexical & Structural Heuristics"]
  C --> C2["Domain & Brand Impersonation Checks"]
  C --> C3["Trainable Naive Bayes + TF-IDF"]
  C --> C4["Allowlist & Custom Rules / Weights"]
  C1 & C2 & C3 & C4 --> D["0-100 Risk Score, Verdict & Highlights"]
  D --> E["Forensic UI, Incident MD, STIX 2.1 & History"]
  E -. "Opt-in on click / paste" .-> F["Live Intel: RDAP + Google DoH + BYOK APIs"]
```

1. **Extraction & Normalization:** Raw `.eml` headers, QR payloads, URLs, and Unicode homoglyphs (e.g., `xn--pple-43d.com` → `аpple.com`) are decoded and converted into an ASCII skeleton without executing or fetching target links.
2. **Hybrid Scoring:** Signals across *Urgency & Social Engineering*, *Link & Domain Anomalies*, *Formatting & Payload Patterns*, *Custom Rules*, and the *Multinomial Naive Bayes + TF-IDF* classifier are weighted, adjusted by any active Allowlist rules, and clamped to `0–100`.
3. **Explainable Output:** Every triggered rule maps directly onto character offsets in the Annotated Threat View, paired with non-navigable defanged IOC cards and defensive guidance.

---

## 3. How Do I Run It?

### Quick Start (< 60 Seconds)

**Prerequisites:** Node.js `>= 20.19.0` and npm.

```bash
git clone https://github.com/vipin-dev3/HexShield.git
cd HexShield
npm ci
npm run dev
```

Open the local URL printed by Vite (typically `http://localhost:5173`).

### Production Build & Preview

```bash
npm run build
npm run preview
```

### Environment Configuration

HexShield requires **zero backend secrets** to run. See [`.env.example`](.env.example). Optional Google Safe Browsing, VirusTotal, and URLhaus API keys can be entered in **Log & Intel Hub → Threat Intel & Companion** and are stored only in your browser's `localStorage`.

### Reference Tables

#### NPM Scripts
| Command | Purpose |
| --- | --- |
| `npm run dev` | Start Vite development server with HMR |
| `npm run build` | Type-check (`tsc -b`) and build optimized chunks into `dist/` |
| `npm run preview` | Serve the production `dist/` bundle locally |
| `npm run lint` | Run ESLint across `src/` |
| `npm run typecheck` | Run strict TypeScript check (`tsc -b --noEmit`) |
| `npm test` | Run Vitest unit test suite |
| `npm run test:coverage` | Run Vitest with V8 coverage report (`coverage/`) |

#### Verdict Thresholds
| Score Range | Verdict | Link Banner |
| --- | --- | --- |
| `0 – 24` | `CLEAN` | `SAFE LINK — Appears Safe to Visit` |
| `25 – 54` | `SUSPICIOUS` | `CAUTION — Verify Before Opening` |
| `55 – 79` | `SPAM` | `UNSAFE LINK — Do Not Open` |
| `80 – 100` | `CRITICAL PHISHING` | `UNSAFE LINK — Do Not Open` |

#### Browser Companion Extension (`extension/`)
1. Start HexShield (`npm run dev` or your deployed URL).
2. Open `chrome://extensions` or `edge://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select `extension/` ([manifest.json](extension/manifest.json)).
4. Right-click any link or text selection on a page and choose **Inspect Link with HexShield**.

---

## 4. Sample Usage & Verified Engine Outputs

Example inputs evaluated by `analyzeThreat` in the test suite (`npm test`):

| Channel | Sample Input | Observed Result |
| --- | --- | --- |
| **URL (`Link Safety Guard`)** | `https://github.com/security` | `CLEAN` (`0/100`, `isVerifiedOfficial: true`) |
| **URL (`Punycode Homoglyph`)** | `https://login.account-verify.xn--pple-43d.com/secure/signin?urgent=true&redirect=wallet-confirm` | `CRITICAL PHISHING` (`100/100`, decoded host `login.account-verify.аpple.com`, brand `Apple`) |
| **SMS (`Smishing`)** | `USPS-POSTAL NOTICE: Your parcel #US99412 is held at customs due to unpaid $2.95 clearance fee... http://usps-redelivery-fee.top/track?id=99412` | `CRITICAL PHISHING` / `SPAM` (`>= 55/100`, suspicious `.top` TLD, defanged `hxxp://`) |
| **Email (`.eml` Headers)** | `Authentication-Results: ... spf=fail; dkim=fail; dmarc=fail` + `Reply-To` mismatch + credential lure | `CRITICAL PHISHING` (`100/100`, `hdr-spf-fail`, `hdr-dkim-fail`, `hdr-dmarc-fail`) |

---

## 5. What Did You Build It With?

All dependencies in [`package.json`](package.json) are pinned to exact versions:

| Package | Version | Justification |
| --- | --- | --- |
| `react` / `react-dom` | `19.3.1` | Component state orchestration for modular security workspaces |
| `typescript` | `5.9.3` | Strict static typing for threat models, rules, and parsers |
| `vite` | `7.3.8` | Fast local dev server and chunk-split production bundling |
| `tailwindcss` / `@tailwindcss/vite` | `4.3.5` | Utility styling paired with CSS variables for 4 live themes |
| `lucide-react` | `0.475.0` | Crisp, consistent iconography across modules and verdict banners |
| `jsqr` | `1.4.0` | Pure-JS client-side QR decoding from Canvas pixel data |
| `qrcode` | `1.5.4` | In-browser sample quishing QR generation for testing |
| `vitest` / `@vitest/coverage-v8` | `4.1.12` | Fast TypeScript unit testing and V8 code coverage reporting |
| `eslint` / `typescript-eslint` | `10.17.0` / `8.75.0` | Static code quality and React Hooks enforcement |
| `playwright` | `1.66.0` | Reproducible headless screenshot automation in `docs/` |

---

## 6. Folder Structure

```text
HexShield/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                # Cross-OS (Ubuntu/macOS/Windows) x Node (20/22/24) CI + npm audit
│   │   └── release.yml           # Tagged (v*) build & GitHub Release packaging
│   └── dependabot.yml            # Weekly npm & GitHub Actions dependency updates
├── docs/
│   ├── capture-screenshots.mjs   # Reproducible Playwright screenshot generator
│   └── screenshots/              # Rendered UI screenshots referenced in README
├── extension/                    # Chrome/Edge Manifest V3 right-click companion
├── src/
│   ├── components/
│   │   ├── modules/              # LinkSafety, MessageEmail, QrQuishing, BatchTriage
│   │   ├── CommandHeader.tsx     # Brand telemetry & live theme switcher
│   │   ├── ModuleSidebar.tsx     # Left navigation rail
│   │   ├── ThreatReportPanel.tsx # Risk gauge, highlights, auth, URL breakdown, exports
│   │   └── ScanHistoryAndRules.tsx
│   ├── data/                     # Sample threat presets & 4 theme definitions
│   ├── engine/                   # spamAnalyzer, emlParser, homoglyphDetector, threatIntel + tests
│   ├── types/                    # TypeScript interfaces for signals, rules, verdicts
│   ├── utils/                    # CSV/JSON/Markdown/STIX 2.1 exporters + tests
│   ├── App.tsx                   # Module orchestration & localStorage persistence
│   └── index.css                 # Theme CSS variables & cyber grid background
├── .env.example                  # Zero-secret architecture & optional Vite vars note
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

---

## 7. Testing, Coverage & Reproducible Demo

Run the full unit test suite and V8 coverage report:

```bash
npm run test:coverage
```

Observed baseline (`vitest run --coverage`): **5 test files, 24 tests passed** (`90.45%` statements, `93.75%` functions, `92.17%` lines across `src/engine/` and `src/utils/`).

Regenerate README screenshots anytime after UI changes (requires `npm run build` and `npx playwright install chromium` once):

```bash
npm run build
node docs/capture-screenshots.mjs
```

---

## 8. Roadmap

- [ ] Optional offline-trained Logistic Regression / character n-gram weight pack (`.json`) exported from public phishing/SMS datasets
- [ ] Lightweight optional proxy worker template for server-side URL redirect expansion
- [ ] Bulk `.eml` folder/archive triage in Batch Triage Center
- [ ] Codecov integration once repository secret is connected

---

## Contributing & License

- Contributions are welcome! Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.
- Security disclosures: see [`SECURITY.md`](SECURITY.md).
- Released under the [MIT License](LICENSE).
