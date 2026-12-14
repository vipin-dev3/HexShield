import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzeThreat, DEFAULT_WEIGHT_PROFILE } from '../engine/spamAnalyzer';
import {
  exportBatchToCsv,
  exportBatchToJson,
  exportHistoryToCsv,
  exportHistoryToJson,
  exportRulepackJson,
  exportStixBundle,
  formatDateTimeCompact,
  formatTimeShort,
} from './exportUtils';

describe('Export & Formatting Utilities', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('formats timestamps and handles invalid ISO dates safely', () => {
    expect(formatTimeShort('not-a-date')).toBe('--:--:--');
    expect(formatDateTimeCompact('not-a-date')).toBe('not-a-date');
    expect(formatTimeShort('2026-12-14T10:20:30.000Z')).toMatch(/\d{2}:\d{2}:\d{2}/);
  });

  it('triggers JSON, CSV, STIX 2.1, and rulepack downloads cleanly', () => {
    const clicks: string[] = [];
    const fakeLink = {
      href: '',
      download: '',
      click: () => {
        clicks.push(fakeLink.download);
      },
    };
    vi.stubGlobal('document', {
      createElement: () => fakeLink,
      body: { appendChild: vi.fn(), removeChild: vi.fn() },
    });
    vi.stubGlobal('URL', {
      createObjectURL: () => 'blob:mock-url',
      revokeObjectURL: vi.fn(),
    });

    const scan = analyzeThreat({
      channel: 'email',
      sender: 'alert@evil.xyz',
      subject: 'Urgent verify',
      text: 'Verify OTP at https://evil.xyz/login, now!',
    });

    exportHistoryToJson([
      {
        id: scan.id,
        timestamp: scan.timestamp,
        channel: scan.channel,
        preview: 'Verify OTP...',
        rawText: scan.rawText,
        sender: scan.sender,
        subject: scan.subject,
        riskScore: scan.riskScore,
        verdict: scan.verdict,
        confidence: scan.confidence,
        urlCount: scan.urls.length,
        allowlistMatched: false,
        topReason: scan.summary,
      },
    ]);
    exportHistoryToCsv([
      {
        id: scan.id,
        timestamp: scan.timestamp,
        channel: scan.channel,
        preview: 'Verify OTP...',
        rawText: scan.rawText,
        sender: scan.sender,
        subject: scan.subject,
        riskScore: scan.riskScore,
        verdict: scan.verdict,
        confidence: scan.confidence,
        urlCount: scan.urls.length,
        allowlistMatched: false,
        topReason: scan.summary,
      },
    ]);
    exportBatchToJson([{ index: 0, input: scan.rawText, result: scan }]);
    exportBatchToCsv([{ index: 0, input: scan.rawText, result: scan }]);
    exportStixBundle(scan);
    exportRulepackJson([], [], DEFAULT_WEIGHT_PROFILE);

    expect(clicks.length).toBe(6);
    expect(clicks[0]).toMatch(/^hexshield-history-.*\.json$/);
    expect(clicks[4]).toMatch(/^hexshield-stix-ioc-.*\.json$/);
    expect(clicks[5]).toMatch(/^hexshield-rulepack-.*\.json$/);
  });
});
