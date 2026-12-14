import { describe, expect, it } from 'vitest';
import {
  analyzeHomoglyphs,
  decodePunycodeDomain,
  decodePunycodeLabel,
  toConfusableSkeleton,
} from './homoglyphDetector';

describe('Unicode Homoglyph & Punycode Detector', () => {
  it('returns plain labels unchanged and decodes valid xn-- Punycode labels', () => {
    expect(decodePunycodeLabel('github')).toBe('github');
    expect(decodePunycodeLabel('xn--')).toBe('xn--');
    expect(decodePunycodeDomain('login.xn--pple-43d.com')).toBe('login.аpple.com');
  });

  it('normalizes Cyrillic, Greek, and full-width confusables plus zero-width characters', () => {
    const mixed = 'p\u03B1yp\u0430l\u200B\uFF0Ecom';
    const res = toConfusableSkeleton(mixed);
    expect(res.confusableCount).toBe(3);
    expect(res.zeroWidthCount).toBe(1);
    expect(res.skeleton).toBe('paypal.com');
    expect(res.scripts).toEqual(expect.arrayContaining(['Latin', 'Greek', 'Cyrillic']));
  });

  it('reports decoded punycode hostname in analyzeHomoglyphs', () => {
    const report = analyzeHomoglyphs('Visit https://xn--pple-43d.com', ['xn--pple-43d.com']);
    expect(report.hasConfusables).toBe(true);
    expect(report.decodedUnicodeHost).toBe('аpple.com');
    expect(report.scriptsDetected).toContain('Cyrillic');
  });
});
