import { AuthVerdict, EmailHeaderAnalysis } from '../types/threat';

export interface ParsedEmlResult {
  sender?: string;
  subject?: string;
  rawHeaders: string;
  bodyText: string;
  analysis: EmailHeaderAnalysis;
}

function extractEmailAddress(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const angleMatch = value.match(/<([^<>\s]+@[^<>\s]+)>/);
  if (angleMatch) return angleMatch[1].toLowerCase();
  const plainMatch = value.match(/([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/i);
  return plainMatch ? plainMatch[1].toLowerCase() : undefined;
}

function domainOfEmail(email: string | undefined): string | undefined {
  if (!email) return undefined;
  const idx = email.lastIndexOf('@');
  return idx >= 0 ? email.slice(idx + 1).toLowerCase() : undefined;
}

function parseAuthMechanism(authHeader: string, mechanism: 'spf' | 'dkim' | 'dmarc'): AuthVerdict {
  const regex = new RegExp(`\\b${mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\\b`, 'i');
  const match = authHeader.match(regex);
  if (!match) return 'unknown';
  const val = match[1].toLowerCase();
  if (val === 'pass') return 'pass';
  if (val === 'fail' || val === 'permerror') return 'fail';
  if (val === 'softfail' || val === 'temperror') return 'softfail';
  if (val === 'neutral') return 'neutral';
  if (val === 'none') return 'none';
  return 'unknown';
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, '$2 ($1)')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\s+\n/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

export function parseRawHeaders(rawHeaderBlock: string): EmailHeaderAnalysis {
  const normalized = rawHeaderBlock.replace(/\r\n/g, '\n');
  if (!normalized.trim()) {
    return {
      hasHeaders: false,
      spf: 'unknown',
      dkim: 'unknown',
      dmarc: 'unknown',
      receivedHops: 0,
      fromReplyToMismatch: false,
      fromReturnPathMismatch: false,
      anomalies: [],
    };
  }

  // Unfold RFC 5322 folded headers (newline followed by space/tab)
  const unfolded = normalized.replace(/\n[ \t]+/g, ' ');
  const lines = unfolded.split('\n');
  const headerMap = new Map<string, string[]>();

  for (const line of lines) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!headerMap.has(key)) headerMap.set(key, []);
    headerMap.get(key)!.push(val);
  }

  const fromRaw = headerMap.get('from')?.[0];
  const replyToRaw = headerMap.get('reply-to')?.[0];
  const returnPathRaw = headerMap.get('return-path')?.[0];
  const subject = headerMap.get('subject')?.[0];
  const date = headerMap.get('date')?.[0];
  const messageId = headerMap.get('message-id')?.[0];
  const authResults = (headerMap.get('authentication-results') ?? []).join(' ; ');
  const receivedSpf = (headerMap.get('received-spf') ?? []).join(' ');
  const receivedHops = (headerMap.get('received') ?? []).length;

  const fromAddress = extractEmailAddress(fromRaw);
  const replyToAddress = extractEmailAddress(replyToRaw);
  const returnPathAddress = extractEmailAddress(returnPathRaw);

  const fromDomain = domainOfEmail(fromAddress);
  const replyToDomain = domainOfEmail(replyToAddress);
  const returnPathDomain = domainOfEmail(returnPathAddress);

  let spf = parseAuthMechanism(authResults, 'spf');
  if (spf === 'unknown' && receivedSpf) {
    if (/\bpass\b/i.test(receivedSpf)) spf = 'pass';
    else if (/\bfail\b/i.test(receivedSpf)) spf = 'fail';
    else if (/\bsoftfail\b/i.test(receivedSpf)) spf = 'softfail';
  }
  const dkim = parseAuthMechanism(authResults, 'dkim');
  const dmarc = parseAuthMechanism(authResults, 'dmarc');

  const fromReplyToMismatch = Boolean(fromDomain && replyToDomain && fromDomain !== replyToDomain);
  const fromReturnPathMismatch = Boolean(
    fromDomain &&
      returnPathDomain &&
      fromDomain !== returnPathDomain &&
      !returnPathDomain.endsWith(`.${fromDomain}`)
  );

  const anomalies: string[] = [];
  if (spf === 'fail' || spf === 'softfail') anomalies.push(`SPF ${spf.toUpperCase()} detected`);
  if (dkim === 'fail') anomalies.push('DKIM signature verification FAILED');
  if (dmarc === 'fail') anomalies.push('DMARC alignment policy FAILED');
  if (fromReplyToMismatch) {
    anomalies.push(`Reply-To domain (${replyToDomain}) differs from From domain (${fromDomain})`);
  }
  if (fromReturnPathMismatch) {
    anomalies.push(`Return-Path domain (${returnPathDomain}) mismatches From domain (${fromDomain})`);
  }
  if (fromDomain && fromDomain.includes('xn--')) {
    anomalies.push(`From domain uses Punycode encoding (${fromDomain})`);
  }

  return {
    hasHeaders: headerMap.size > 0,
    fromAddress,
    fromDomain,
    replyToAddress,
    replyToDomain,
    returnPathAddress,
    returnPathDomain,
    subject,
    date,
    messageId,
    spf,
    dkim,
    dmarc,
    receivedHops,
    fromReplyToMismatch,
    fromReturnPathMismatch,
    anomalies,
  };
}

export function parseRawEml(rawEmlContent: string): ParsedEmlResult {
  const normalized = rawEmlContent.replace(/\r\n/g, '\n');
  const splitIdx = normalized.indexOf('\n\n');

  const rawHeaders = splitIdx >= 0 ? normalized.slice(0, splitIdx) : '';
  let rawBody = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : normalized;

  // Handle basic multipart MIME bodies if present
  const boundaryMatch = rawHeaders.match(/boundary=["']?([^"';\s]+)["']?/i);
  if (boundaryMatch && rawBody.includes(boundaryMatch[1])) {
    const parts = rawBody.split(`--${boundaryMatch[1]}`);
    const plainPart = parts.find((p) => /content-type:\s*text\/plain/i.test(p));
    const htmlPart = parts.find((p) => /content-type:\s*text\/html/i.test(p));
    const chosen = plainPart ?? htmlPart;
    if (chosen) {
      const partBodyIdx = chosen.indexOf('\n\n');
      if (partBodyIdx >= 0) {
        const content = chosen.slice(partBodyIdx + 2).replace(/--\s*$/, '').trim();
        rawBody = /text\/html/i.test(chosen) ? stripHtmlTags(content) : content;
      }
    }
  } else if (/<html|<body|<div|<p/i.test(rawBody)) {
    rawBody = stripHtmlTags(rawBody);
  }

  const analysis = parseRawHeaders(rawHeaders);
  return {
    sender: analysis.fromAddress,
    subject: analysis.subject,
    rawHeaders,
    bodyText: rawBody.trim(),
    analysis,
  };
}
