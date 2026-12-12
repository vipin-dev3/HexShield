import { HomoglyphReport } from '../types/threat';

// Common Cyrillic, Greek, and full-width lookalike mappings to ASCII skeleton
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u0456': 'i', '\u0406': 'I',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  '\u0455': 's', '\u0405': 'S',
  '\u0458': 'j', '\u0408': 'J',
  '\u043A': 'k', '\u041A': 'K',
  '\u043C': 'm', '\u041C': 'M',
  '\u043D': 'h', '\u041D': 'H',
  '\u0442': 't', '\u0422': 'T',
  '\u0432': 'b', '\u0412': 'B',
  '\u04CF': 'l', '\u04C0': 'I',
  '\u0501': 'd', '\u051B': 'q',
  // Greek
  '\u03B1': 'a', '\u0391': 'A',
  '\u03B2': 'b', '\u0392': 'B',
  '\u03B5': 'e', '\u0395': 'E',
  '\u03B9': 'i', '\u0399': 'I',
  '\u03BA': 'k', '\u039A': 'K',
  '\u03BD': 'v', '\u039D': 'N',
  '\u03BF': 'o', '\u039F': 'O',
  '\u03C1': 'p', '\u03A1': 'P',
  '\u03C4': 't', '\u03A4': 'T',
  '\u03C5': 'u', '\u03A5': 'Y',
  '\u03C7': 'x', '\u03A7': 'X',
  // Special Latin / mathematical / leet accents
  '\u0131': 'i', // dotless i
  '\u0261': 'g', // script g
  '\u2010': '-', '\u2011': '-', '\u2212': '-',
};

const ZERO_WIDTH_REGEX = /[\u200B-\u200D\u2060\uFEFF]/g;

// RFC 3492 Punycode Bootstring decoder for xn-- labels
const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;

function adaptBias(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - TMIN) * TMAX) >> 1) {
    d = Math.floor(d / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

function decodeDigit(cp: number): number {
  if (cp - 48 < 10) return cp - 22; // 0-9 -> 26-35
  if (cp - 65 < 26) return cp - 65; // A-Z -> 0-25
  if (cp - 97 < 26) return cp - 97; // a-z -> 0-25
  return BASE;
}

export function decodePunycodeLabel(label: string): string {
  const lower = label.toLowerCase();
  if (!lower.startsWith('xn--')) return label;
  const input = lower.slice(4);
  if (!input) return label;

  try {
    const output: number[] = [];
    const basicEnd = input.lastIndexOf('-');
    let idx = 0;

    if (basicEnd > 0) {
      for (let j = 0; j < basicEnd; j += 1) {
        const cp = input.charCodeAt(j);
        if (cp >= 128) return label;
        output.push(cp);
      }
      idx = basicEnd + 1;
    }

    let n = INITIAL_N;
    let i = 0;
    let bias = INITIAL_BIAS;

    while (idx < input.length) {
      const oldi = i;
      let w = 1;
      let k = BASE;

      while (true) {
        if (idx >= input.length) return label;
        const digit = decodeDigit(input.charCodeAt(idx++));
        if (digit >= BASE) return label;
        i += digit * w;
        const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
        if (digit < t) break;
        w *= BASE - t;
        k += BASE;
      }

      const outLen = output.length + 1;
      bias = adaptBias(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      output.splice(i, 0, n);
      i += 1;
    }

    return String.fromCodePoint(...output);
  } catch {
    return label;
  }
}

export function decodePunycodeDomain(hostname: string): string {
  return hostname
    .split('.')
    .map((label) => (label.toLowerCase().startsWith('xn--') ? decodePunycodeLabel(label) : label))
    .join('.');
}

export function toConfusableSkeleton(text: string): {
  skeleton: string;
  confusableCount: number;
  zeroWidthCount: number;
  scripts: string[];
} {
  let confusableCount = 0;
  let zeroWidthCount = 0;
  const scripts = new Set<string>();

  const stripped = text.replace(ZERO_WIDTH_REGEX, () => {
    zeroWidthCount += 1;
    return '';
  });

  let skeleton = '';
  for (const ch of stripped) {
    const code = ch.codePointAt(0) ?? 0;
    if (code >= 0x0400 && code <= 0x04ff) scripts.add('Cyrillic');
    else if (code >= 0x0370 && code <= 0x03ff) scripts.add('Greek');
    else if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a)) scripts.add('Latin');

    if (CONFUSABLE_MAP[ch]) {
      skeleton += CONFUSABLE_MAP[ch];
      confusableCount += 1;
    } else if (code >= 0xff01 && code <= 0xff5e) {
      // Full-width ASCII variants
      skeleton += String.fromCodePoint(code - 0xfee0);
      confusableCount += 1;
    } else {
      skeleton += ch;
    }
  }

  return {
    skeleton,
    confusableCount,
    zeroWidthCount,
    scripts: Array.from(scripts),
  };
}

export function analyzeHomoglyphs(text: string, punycodeHostnames: string[] = []): HomoglyphReport {
  const { skeleton, confusableCount, zeroWidthCount, scripts } = toConfusableSkeleton(text);
  let decodedUnicodeHost: string | undefined;

  for (const host of punycodeHostnames) {
    const decoded = decodePunycodeDomain(host);
    if (decoded !== host) {
      decodedUnicodeHost = decoded;
      const hostStats = toConfusableSkeleton(decoded);
      hostStats.scripts.forEach((s) => {
        if (!scripts.includes(s)) scripts.push(s);
      });
      break;
    }
  }

  return {
    hasConfusables: confusableCount > 0 || zeroWidthCount > 0 || Boolean(decodedUnicodeHost),
    confusableCount,
    zeroWidthCount,
    decodedUnicodeHost,
    skeletonText: confusableCount > 0 || zeroWidthCount > 0 ? skeleton : undefined,
    scriptsDetected: scripts,
  };
}
