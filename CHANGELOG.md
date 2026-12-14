# Changelog

All notable changes to **HexShield** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added
- **Modular Cyber Threat Intelligence Console** with dedicated workspaces:
  - **Link Safety Guard**: Paste-to-scan URL verification (`SAFE LINK` / `CAUTION` / `UNSAFE LINK`), 6-point safety checklist, verified official domain detection, dangerous URI scheme (`javascript:`/`data:`) checks, and opt-in live RDAP + Google DNS-over-HTTPS enrichment.
  - **Message & EML Inspector**: SMS/Chat and Email analysis with `.eml` file upload, RFC-5322 header parsing (`SPF`, `DKIM`, `DMARC`, `Reply-To`, `Return-Path`, `Received` hops), and Live Scan mode.
  - **QR Quishing Lab**: Offline QR code decoding from uploaded images or pasted screenshots via `jsqr` plus a sample quishing QR generator.
  - **Batch Triage Center**: Multi-line `.txt` / `.csv` ingestion, verdict filtering, and `.json` / `.csv` export.
  - **Policy & Rules Studio**: `localStorage`-persisted Allowlist (`domain`, `sender`, `keyword`), custom `keyword`/`regex`/`domain` detection rules, category weight multipliers, and rulepack JSON import/export.
  - **Scan Log & Intel Hub**: Searchable scan history, Incident Markdown & STIX 2.1 IOC exports, optional BYOK threat-intel connectors, selection bookmarklet, and Manifest V3 browser companion (`extension/`).
- **Hybrid Scoring Engine**: Explainable heuristics combined with a client-side Multinomial Naive Bayes + TF-IDF classifier (`Train Safe` / `Train Spam` calibration) and RFC 3492 Punycode + Cyrillic/Greek Unicode homoglyph detection.
- **Multi-Theme System**: `Arctic Daylight` (default), `Cyber Ops`, `Midnight Matrix`, and `Crimson SOC`.
- **Repository & CI Infrastructure**: ESLint, Vitest + V8 coverage, GitHub Actions CI matrix (Ubuntu/macOS/Windows across Node 20/22/24), tagged GitHub Release workflow, Dependabot, pre-commit hooks, and reproducible Playwright screenshot generator.
