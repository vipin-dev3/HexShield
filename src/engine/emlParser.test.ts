import { describe, expect, it } from 'vitest';
import { parseRawEml, parseRawHeaders } from './emlParser';

describe('EML & RFC-5322 Header Parser', () => {
  it('handles empty headers gracefully', () => {
    const res = parseRawHeaders('   \n  ');
    expect(res.hasHeaders).toBe(false);
    expect(res.spf).toBe('unknown');
    expect(res.dkim).toBe('unknown');
    expect(res.dmarc).toBe('unknown');
    expect(res.anomalies).toEqual([]);
  });

  it('parses folded headers, Received-SPF, and alignment pass states', () => {
    const raw = [
      'From: "GitHub" <noreply@github.com>',
      'Reply-To: <support@github.com>',
      'Return-Path: <bounce@mailer.github.com>',
      'Subject: Weekly',
      ' security digest',
      'Received-SPF: pass (domain of github.com designates sender)',
      'Authentication-Results: mx.local; dkim=pass; dmarc=pass',
      'Received: from out1.github.com by mx.local',
      'Received: from internal.github.com by out1.github.com',
    ].join('\n');

    const res = parseRawHeaders(raw);
    expect(res.hasHeaders).toBe(true);
    expect(res.fromDomain).toBe('github.com');
    expect(res.subject).toBe('Weekly security digest');
    expect(res.spf).toBe('pass');
    expect(res.dkim).toBe('pass');
    expect(res.dmarc).toBe('pass');
    expect(res.receivedHops).toBe(2);
    expect(res.fromReplyToMismatch).toBe(false);
    expect(res.fromReturnPathMismatch).toBe(false);
  });

  it('detects punycode From domain and softfail/fail mechanisms', () => {
    const raw = [
      'From: <alert@xn--pple-43d.com>',
      'Reply-To: <drop@evil.top>',
      'Return-Path: <bounce@relay.xyz>',
      'Authentication-Results: mx.local; spf=softfail; dkim=fail; dmarc=fail',
    ].join('\n');

    const res = parseRawHeaders(raw);
    expect(res.spf).toBe('softfail');
    expect(res.dkim).toBe('fail');
    expect(res.dmarc).toBe('fail');
    expect(res.fromReplyToMismatch).toBe(true);
    expect(res.fromReturnPathMismatch).toBe(true);
    expect(res.anomalies.some((a) => a.includes('Punycode'))).toBe(true);
  });

  it('extracts plain-text or stripped-HTML body from multipart MIME .eml', () => {
    const eml = [
      'From: "Team" <team@example.com>',
      'Subject: HTML Notice',
      'Content-Type: multipart/alternative; boundary="bnd-123"',
      '',
      '--bnd-123',
      'Content-Type: text/html; charset="UTF-8"',
      '',
      '<html><body><p>Hello&nbsp;world &amp; <a href="https://example.com/ok">click here</a></p></body></html>',
      '--bnd-123--',
    ].join('\n');

    const parsed = parseRawEml(eml);
    expect(parsed.sender).toBe('team@example.com');
    expect(parsed.subject).toBe('HTML Notice');
    expect(parsed.bodyText).toContain('Hello world & click here (https://example.com/ok)');
  });
});
