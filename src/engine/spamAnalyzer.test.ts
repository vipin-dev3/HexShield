import { describe, expect, it } from 'vitest';
import {
  analyzeThreat,
  defangUrl,
  extractUrlsWithOffsets,
  HybridNaiveBayesClassifier,
  inspectUrl,
} from './spamAnalyzer';
import { decodePunycodeDomain, analyzeHomoglyphs } from './homoglyphDetector';
import { parseRawEml } from './emlParser';
import { SAMPLE_EML_FILE, SAMPLE_PRESETS } from '../data/samplePresets';
import { AllowlistRule, CustomDetectionRule } from '../types/threat';
import { formatIncidentMarkdown } from '../utils/exportUtils';

describe('HexShield Engine', () => {
  it('classifies legitimate transactional SMS as CLEAN', () => {
    const preset = SAMPLE_PRESETS.find((p) => p.id === 'clean-order-update')!;
    const result = analyzeThreat({
      channel: preset.channel,
      text: preset.text,
      sender: preset.sender,
    });
    expect(result.verdict).toBe('CLEAN');
    expect(result.riskScore).toBeLessThan(25);
  });

  it('detects fake parcel / customs smishing as high-risk threat', () => {
    const preset = SAMPLE_PRESETS.find((p) => p.id === 'smishing-customs-parcel')!;
    const result = analyzeThreat({
      channel: preset.channel,
      text: preset.text,
      sender: preset.sender,
    });
    expect(['SPAM', 'CRITICAL PHISHING']).toContain(result.verdict);
    expect(result.riskScore).toBeGreaterThanOrEqual(55);
    expect(result.urls.length).toBe(1);
    expect(result.urls[0].isSuspiciousTld).toBe(true);
    expect(result.urls[0].defanged).toContain('hxxp://');
  });

  it('detects urgent bank suspension phishing email as CRITICAL PHISHING', () => {
    const preset = SAMPLE_PRESETS.find((p) => p.id === 'phishing-bank-suspension')!;
    const result = analyzeThreat({
      channel: preset.channel,
      text: preset.text,
      sender: preset.sender,
      subject: preset.subject,
      rawHeaders: preset.rawHeaders,
    });
    expect(result.verdict).toBe('CRITICAL PHISHING');
    expect(result.riskScore).toBeGreaterThanOrEqual(80);
    expect(result.emailHeaders?.spf).toBe('fail');
    expect(result.emailHeaders?.fromReplyToMismatch).toBe(true);
  });

  it('decodes Punycode xn-- domains and catches homoglyph brand impersonation', () => {
    const decoded = decodePunycodeDomain('xn--pple-43d.com');
    expect(decoded).toBe('аpple.com'); // Cyrillic 'а'

    const preset = SAMPLE_PRESETS.find((p) => p.id === 'lookalike-punycode-url')!;
    const result = analyzeThreat({
      channel: preset.channel,
      text: preset.text,
    });
    expect(result.verdict).toBe('CRITICAL PHISHING');
    expect(result.urls[0].isPunycode).toBe(true);
    expect(result.urls[0].decodedUnicodeHost).toContain('аpple.com');
    expect(result.urls[0].hasBrandImpersonation).toBe(true);
    expect(result.urls[0].impersonatedBrand).toBe('Apple');
  });

  it('detects mixed-script Cyrillic homoglyphs and zero-width obfuscation in body text', () => {
    const obfuscated = 'Urgent: v\u0435rify\u200B your \u0430ccount immediately';
    const report = analyzeHomoglyphs(obfuscated);
    expect(report.hasConfusables).toBe(true);
    expect(report.confusableCount).toBe(2);
    expect(report.zeroWidthCount).toBe(1);
    expect(report.scriptsDetected).toContain('Cyrillic');
  });

  it('parses raw .eml files and scores SPF/DKIM/DMARC failures', () => {
    const parsed = parseRawEml(SAMPLE_EML_FILE);
    expect(parsed.sender).toBe('alert@microsoft-auth-notice.xyz');
    expect(parsed.analysis.spf).toBe('fail');
    expect(parsed.analysis.dkim).toBe('fail');
    expect(parsed.analysis.dmarc).toBe('fail');
    expect(parsed.analysis.fromReplyToMismatch).toBe(true);

    const result = analyzeThreat({
      channel: 'email',
      text: parsed.bodyText,
      sender: parsed.sender,
      subject: parsed.subject,
      rawHeaders: parsed.rawHeaders,
    });
    expect(result.verdict).toBe('CRITICAL PHISHING');
    expect(result.signals.some((s) => s.id === 'hdr-dmarc-fail')).toBe(true);
  });

  it('applies custom detection rules and weight profile multipliers', () => {
    const customRules: CustomDetectionRule[] = [
      {
        id: 'cr-1',
        name: 'Gift Card Executive Lure',
        type: 'regex',
        pattern: 'kindly\\s+purchase\\s+apple\\s+cards',
        weight: 40,
        severity: 'critical',
        enabled: true,
        createdAt: new Date().toISOString(),
      },
    ];
    const result = analyzeThreat(
      {
        channel: 'email',
        text: 'Hi, I am in a meeting. Kindly purchase Apple cards right now.',
      },
      { customRules }
    );
    expect(result.signals.some((s) => s.id === 'custom-cr-1')).toBe(true);
    expect(result.riskScore).toBeGreaterThanOrEqual(40);
  });

  it('defangs URLs safely and skips plain email addresses during URL extraction', () => {
    expect(defangUrl('https://evil.xyz/login')).toBe('hxxps://evil[.]xyz/login');
    const matches = extractUrlsWithOffsets('Contact user@example.com or visit http://bit.ly/demo.');
    expect(matches.map((m) => m.raw)).toEqual(['http://bit.ly/demo']);
  });

  it('applies allowlist rules to reduce false positives and emit Allowlist Matched', () => {
    const rules: AllowlistRule[] = [
      {
        id: 'r1',
        type: 'domain',
        value: 'bit.ly',
        enabled: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'r2',
        type: 'keyword',
        value: 'Flash offer',
        enabled: true,
        createdAt: new Date().toISOString(),
      },
    ];
    const preset = SAMPLE_PRESETS.find((p) => p.id === 'suspicious-promo-sms')!;
    const baseline = analyzeThreat({ channel: preset.channel, text: preset.text }, []);
    const allowlisted = analyzeThreat({ channel: preset.channel, text: preset.text }, rules);

    expect(allowlisted.allowlistMatches.length).toBe(2);
    expect(allowlisted.riskScore).toBeLessThan(baseline.riskScore);
  });

  it('inspects IP host URLs and generates defanged Incident Markdown', () => {
    const info = inspectUrl('http://198.51.100.42/secure-login', []);
    expect(info.isIpAddress).toBe(true);
    expect(info.hasCredentialPath).toBe(true);
    expect(info.riskScore).toBeGreaterThanOrEqual(55);

    const res = analyzeThreat({
      channel: 'url',
      text: 'http://198.51.100.42/secure-login',
    });
    const md = formatIncidentMarkdown(res);
    expect(md).toContain('HexShield Incident Triage Report');
    expect(md).toContain('hxxp://198[.]51[.]100[.]42/secure-login');
  });

  it('supports incremental calibration on Naive Bayes + TF-IDF classifier', () => {
    const clf = new HybridNaiveBayesClassifier();
    const sample = 'Internal quarterly engineering metrics sync at 3pm in confluence';
    const before = clf.classify(sample);
    clf.addTrainingSample(sample, 'ham');
    const after = clf.classify(sample);
    expect(after.spamProbability).toBeLessThanOrEqual(before.spamProbability + 0.05);
    expect(clf.getStats().customSamplesCount).toBe(1);
  });

  it('distinguishes safe official HTTPS links from shorteners and dangerous URI schemes', () => {
    const safeGithub = analyzeThreat({ channel: 'url', text: 'https://github.com/security' });
    expect(safeGithub.verdict).toBe('CLEAN');
    expect(safeGithub.riskScore).toBe(0);
    expect(safeGithub.urls[0].isVerifiedOfficial).toBe(true);

    const safeGoogleSignIn = analyzeThreat({
      channel: 'url',
      text: 'https://accounts.google.com/signin',
    });
    expect(safeGoogleSignIn.verdict).toBe('CLEAN');
    expect(safeGoogleSignIn.urls[0].isVerifiedOfficial).toBe(true);

    const xssUri = analyzeThreat({ channel: 'url', text: 'javascript:alert(document.cookie)' });
    expect(xssUri.verdict).toBe('CRITICAL PHISHING');
    expect(xssUri.riskScore).toBeGreaterThanOrEqual(80);
  });
});
