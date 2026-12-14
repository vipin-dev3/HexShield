# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **HexShield** (for example: unsafe link rendering, XSS in the Annotated Threat View, parser DoS/ReDoS, or extension privilege issues):

1. **Do not** open a public GitHub issue with exploit details.
2. Open a private GitHub Security Advisory via the **Security** tab of `vipin-dev3/HexShield`, or contact the maintainer (`vipinbb1999@gmail.com`) with reproduction steps and impact.
3. Expect an acknowledgment within **48 hours** and a remediation plan before public disclosure.

## Design Safety Guarantees

- Untrusted URLs are always rendered as non-navigable elements (`<button>` / `<span>`) and defanged (`hxxp://` / `[.]`) by default.
- Core analysis runs offline in browser memory; optional RDAP/DNS-over-HTTPS and BYOK threat-intel lookups are strictly opt-in.
