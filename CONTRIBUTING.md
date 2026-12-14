# Contributing to HexShield

Thank you for helping make **HexShield** more accurate, safe, and usable.

## Development Setup

```bash
git clone https://github.com/vipin-dev3/HexShield.git
cd HexShield
npm ci
npm run dev
```

## Verification Checks

Before opening a pull request, confirm all checks pass locally:

```bash
npm run lint
npx tsc -b
npm run test:coverage
npm run build
```

## Coding & Safety Guidelines

1. **Non-Navigable URLs:** Never render untrusted URLs as clickable `<a href>` elements. Keep defanged (`hxxp://` / `[.]`) rendering intact.
2. **Client-Side Privacy:** Core detection must work offline without transmitting user payloads to third-party servers. Any external lookup (e.g., RDAP, DNS-over-HTTPS, BYOK threat intel) must remain strictly opt-in.
3. **Rule & Engine Tests:** Any new heuristic rule, parser edge case, or URL check must include unit tests in `src/engine/`.
4. **Conventional Commits:** Use `feat:`, `fix:`, `docs:`, `test:`, `ci:`, or `chore:` prefixes with concise explanations of *why* the change is needed.
5. **Demo Assets:** If UI layout or theme styling changes, regenerate screenshots with `node docs/capture-screenshots.mjs` before committing.

## Pull Request Checklist

- [ ] ESLint and `tsc -b` pass with zero errors
- [ ] All Vitest unit tests pass and coverage remains healthy
- [ ] Production build (`npm run build`) succeeds
- [ ] `CHANGELOG.md` and `README.md` updated if user-facing behavior changed
