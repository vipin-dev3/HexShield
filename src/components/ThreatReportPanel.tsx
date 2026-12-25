import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Brain,
  Check,
  CheckCircle2,
  ClipboardCopy,
  Eye,
  EyeOff,
  FileJson,
  Globe,
  Info,
  Languages,
  Lock,
  MailCheck,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  ThumbsDown,
  ThumbsUp,
  WrapText,
} from 'lucide-react';
import {
  AuthVerdict,
  DomainEnrichmentResult,
  HighlightSpan,
  ThreatAnalysisResult,
  ThreatIntelConfig,
  ThreatSignal,
  ThreatVerdict,
} from '../types/threat';
import { defangUrl } from '../engine/spamAnalyzer';
import { enrichDomainIntel } from '../engine/threatIntel';
import { exportStixBundle, formatIncidentMarkdown } from '../utils/exportUtils';

interface ThreatReportPanelProps {
  result: ThreatAnalysisResult | null;
  isScanning: boolean;
  onAddAllowlistDomain: (domain: string) => void;
  onTrainSample: (text: string, label: 'spam' | 'ham') => void;
  lastTrainedFeedback: { scanId: string; label: 'spam' | 'ham' } | null;
  intelConfig: ThreatIntelConfig;
  autoVerifySignal: number;
}

function getVerdictTheme(verdict: ThreatVerdict) {
  switch (verdict) {
    case 'CRITICAL PHISHING':
      return {
        color: '#f43f5e',
        bg: 'bg-[#f43f5e]/15',
        border: 'border-[#f43f5e]/45',
        text: 'text-[#f43f5e]',
        bar: 'bg-[#f43f5e]',
        icon: <ShieldX className="h-4 w-4 text-[#f43f5e]" />,
      };
    case 'SPAM':
      return {
        color: '#f43f5e',
        bg: 'bg-[#f43f5e]/12',
        border: 'border-[#f43f5e]/35',
        text: 'text-[#e11d48]',
        bar: 'bg-[#fb7185]',
        icon: <ShieldAlert className="h-4 w-4 text-[#f43f5e]" />,
      };
    case 'SUSPICIOUS':
      return {
        color: '#f59e0b',
        bg: 'bg-[#f59e0b]/14',
        border: 'border-[#f59e0b]/40',
        text: 'text-[#d97706]',
        bar: 'bg-[#f59e0b]',
        icon: <AlertTriangle className="h-4 w-4 text-[#f59e0b]" />,
      };
    case 'CLEAN':
      return {
        color: '#10b981',
        bg: 'bg-[#10b981]/12',
        border: 'border-[#10b981]/35',
        text: 'text-[#10b981]',
        bar: 'bg-[#10b981]',
        icon: <ShieldCheck className="h-4 w-4 text-[#10b981]" />,
      };
  }
}

function getHighlightStyle(span: HighlightSpan, isSelected: boolean): string {
  const ring = isSelected ? 'ring-2 ring-[var(--hx-accent)] ring-offset-1 ring-offset-[var(--hx-bg)]' : '';
  if (span.weight === 0 && span.isUrl) {
    return `border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)] ${ring}`;
  }
  switch (span.severity) {
    case 'critical':
      return `border border-[#f43f5e]/55 bg-[#f43f5e]/20 text-[#f43f5e] font-semibold ${ring}`;
    case 'high':
      return `border border-[#f43f5e]/40 bg-[#f43f5e]/14 text-[#e11d48] font-medium ${ring}`;
    case 'medium':
      return `border border-[#f59e0b]/45 bg-[#f59e0b]/18 text-[#d97706] font-medium ${ring}`;
    case 'low':
      return `border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)] ${ring}`;
  }
}

function getSignalBadgeStyle(severity: ThreatSignal['severity']): string {
  switch (severity) {
    case 'critical':
      return 'border-[#f43f5e]/45 bg-[#f43f5e]/15 text-[#f43f5e]';
    case 'high':
      return 'border-[#f43f5e]/35 bg-[#f43f5e]/10 text-[#e11d48]';
    case 'medium':
      return 'border-[#f59e0b]/40 bg-[#f59e0b]/12 text-[#d97706]';
    case 'safe':
      return 'border-[#10b981]/40 bg-[#10b981]/12 text-[#10b981]';
    default:
      return 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]';
  }
}

function authBadgeStyle(verdict: AuthVerdict): string {
  if (verdict === 'pass') return 'border-[#10b981]/40 bg-[#10b981]/15 text-[#10b981]';
  if (verdict === 'fail') return 'border-[#f43f5e]/45 bg-[#f43f5e]/15 text-[#f43f5e]';
  if (verdict === 'softfail' || verdict === 'none') {
    return 'border-[#f59e0b]/40 bg-[#f59e0b]/15 text-[#d97706]';
  }
  return 'border-[var(--hx-border)] bg-[var(--hx-surface-2)] text-[var(--hx-muted)]';
}

export const ThreatReportPanel: React.FC<ThreatReportPanelProps> = ({
  result,
  isScanning,
  onAddAllowlistDomain,
  onTrainSample,
  lastTrainedFeedback,
  intelConfig,
  autoVerifySignal,
}) => {
  const [defangUrlsInView, setDefangUrlsInView] = useState(true);
  const [wrapLines, setWrapLines] = useState(true);
  const [selectedSpanState, setSelectedSpanState] = useState<{
    scanId: string;
    span: HighlightSpan | null;
  } | null>(null);
  const [copiedScanId, setCopiedScanId] = useState<string | null>(null);
  const [copiedPayloadId, setCopiedPayloadId] = useState<string | null>(null);
  const [intelByDomain, setIntelByDomain] = useState<Record<string, DomainEnrichmentResult>>({});

  const selectedSpan =
    selectedSpanState && selectedSpanState.scanId === result?.id
      ? selectedSpanState.span
      : result?.highlights[0] ?? null;

  const copiedIncident = copiedScanId !== null && copiedScanId === result?.id;
  const copiedPayload = copiedPayloadId !== null && copiedPayloadId === result?.id;

  const primaryDomain = result?.urls[0]?.registrableDomain ?? '';
  const primaryRawUrl = result?.urls[0]?.raw ?? '';
  const primaryIsIp = result?.urls[0]?.isIpAddress ?? false;

  useEffect(() => {
    if (!autoVerifySignal || !primaryDomain || primaryIsIp) return;
    let cancelled = false;
    Promise.resolve().then(() => {
      if (cancelled) return;
      setIntelByDomain((prev) => ({
        ...prev,
        [primaryDomain]: { domain: primaryDomain, status: 'loading', errors: [] },
      }));
      enrichDomainIntel(primaryDomain, primaryRawUrl, intelConfig).then((enriched) => {
        if (!cancelled) {
          setIntelByDomain((prev) => ({
            ...prev,
            [primaryDomain]: enriched,
          }));
        }
      });
    });
    return () => {
      cancelled = true;
    };
  }, [autoVerifySignal, primaryDomain, primaryRawUrl, primaryIsIp, intelConfig]);

  const annotatedSegments = useMemo(() => {
    if (!result) return [];
    const text = result.rawText;
    const spans = result.highlights;
    const segments: Array<
      | { kind: 'plain'; text: string; key: string }
      | { kind: 'highlight'; span: HighlightSpan; displayText: string; key: string }
    > = [];

    let cursor = 0;
    for (const span of spans) {
      if (span.start > cursor) {
        segments.push({
          kind: 'plain',
          text: text.slice(cursor, span.start),
          key: `plain-${cursor}`,
        });
      }
      const rawSlice = text.slice(span.start, span.end);
      const displayText = span.isUrl && defangUrlsInView ? defangUrl(rawSlice) : rawSlice;
      segments.push({
        kind: 'highlight',
        span,
        displayText,
        key: span.id,
      });
      cursor = span.end;
    }

    if (cursor < text.length) {
      segments.push({
        kind: 'plain',
        text: text.slice(cursor),
        key: `plain-${cursor}`,
      });
    }

    return segments;
  }, [result, defangUrlsInView]);

  const handleCopyIncident = async () => {
    if (!result) return;
    const md = formatIncidentMarkdown(result);
    try {
      await navigator.clipboard.writeText(md);
      const currentScanId = result.id;
      setCopiedScanId(currentScanId);
      window.setTimeout(() => {
        setCopiedScanId((prev) => (prev === currentScanId ? null : prev));
      }, 2000);
    } catch {
      // ignore
    }
  };

  const handleRunDomainIntel = async (domain: string, rawUrl: string) => {
    if (!domain) return;
    setIntelByDomain((prev) => ({
      ...prev,
      [domain]: { domain, status: 'loading', errors: [] },
    }));
    const enriched = await enrichDomainIntel(domain, rawUrl, intelConfig);
    setIntelByDomain((prev) => ({
      ...prev,
      [domain]: enriched,
    }));
  };

  const handleCopyPayload = async () => {
    if (!result) return;
    const textToCopy = defangUrlsInView
      ? result.urls.reduce((acc, u) => acc.split(u.raw).join(u.defanged), result.rawText)
      : result.rawText;
    try {
      await navigator.clipboard.writeText(textToCopy);
      const currentScanId = result.id;
      setCopiedPayloadId(currentScanId);
      window.setTimeout(() => {
        setCopiedPayloadId((prev) => (prev === currentScanId ? null : prev));
      }, 2000);
    } catch {
      // ignore
    }
  };

  if (!result) {
    return (
      <section className="hx-card flex min-h-[480px] flex-col items-center justify-center rounded-2xl p-8 text-center">
        <div className="hx-panel mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border-[var(--hx-border-strong)]">
          <ShieldCheck className="h-7 w-7 text-[var(--hx-accent)]" />
        </div>
        <h3 className="text-base font-bold text-[var(--hx-text)]">HexShield Forensics Ready</h3>
        <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[var(--hx-muted)]">
          Choose an inspection module on the left to evaluate links, SMS messages, .eml headers, QR
          images, or bulk queues.
        </p>
      </section>
    );
  }

  const theme = getVerdictTheme(result.verdict);
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (result.riskScore / 100) * circumference;
  const trainedThisScan = lastTrainedFeedback?.scanId === result.id ? lastTrainedFeedback.label : null;

  return (
    <section
      id="threat-report-panel"
      className="hx-card min-w-0 relative flex scroll-mt-20 flex-col rounded-2xl overflow-hidden"
    >
      {/* Subtle Scan Progress Pulse Bar */}
      <div className="h-1 w-full bg-[var(--hx-surface-inset)] overflow-hidden">
        {isScanning ? (
          <div
            className="h-full w-1/3 animate-scan-sweep"
            style={{
              background: 'linear-gradient(90deg, transparent, var(--hx-accent), transparent)',
            }}
          />
        ) : (
          <div
            className="h-full transition-all duration-500"
            style={{ width: `${Math.max(8, result.riskScore)}%`, backgroundColor: theme.color }}
          />
        )}
      </div>

      {/* Module 1: Verdict Gauge & Actions */}
      <div className="border-b border-[var(--hx-border)] p-4 sm:p-5">
        <div className="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex flex-col sm:flex-row sm:items-center gap-3.5 sm:gap-4">
            <div className="relative flex h-20 w-20 sm:h-24 sm:w-24 shrink-0 items-center justify-center">
              <svg className="h-20 w-20 sm:h-24 sm:w-24 -rotate-90" viewBox="0 0 100 100">
                <circle
                  cx="50"
                  cy="50"
                  r={radius}
                  fill="none"
                  stroke="var(--hx-surface-2)"
                  strokeWidth="8"
                />
                <circle
                  cx="50"
                  cy="50"
                  r={radius}
                  fill="none"
                  stroke={theme.color}
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={strokeDashoffset}
                  className="transition-all duration-500 ease-out"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-mono text-2xl font-bold leading-none text-[var(--hx-text)] tabular-nums">
                  {result.riskScore}
                </span>
                <span className="mt-0.5 font-mono text-[10px] uppercase tracking-wider text-[var(--hx-muted)]">
                  / 100
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-bold tracking-wide ${theme.border} ${theme.bg} ${theme.text}`}
                >
                  {theme.icon}
                  {result.verdict}
                </span>

                <span className="hx-panel rounded-lg px-2.5 py-1 font-mono text-xs text-[var(--hx-text-soft)] tabular-nums">
                  Confidence: <strong className="text-[var(--hx-accent)]">{result.confidence}%</strong>
                </span>

                {result.allowlistMatches.length > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-lg border border-[#10b981]/45 bg-[#10b981]/15 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#10b981]">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Allowlist Matched
                  </span>
                )}
              </div>

              <p className="text-xs leading-relaxed text-[var(--hx-text-soft)]">{result.summary}</p>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--hx-muted)] tabular-nums">
                <span className="uppercase text-[var(--hx-accent)] font-semibold">
                  {result.channel}
                </span>
                <span>•</span>
                <span>
                  {result.signals.length} signal{result.signals.length === 1 ? '' : 's'}
                </span>
                <span>•</span>
                <span>
                  {result.urls.length} URL{result.urls.length === 1 ? '' : 's'}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-col items-start gap-2 xl:items-end">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={handleCopyIncident}
                className="hx-panel inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
              >
                {copiedIncident ? (
                  <>
                    <Check className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[#10b981]" />
                    <span className="text-[#10b981]">Copied MD</span>
                  </>
                ) : (
                  <>
                    <ClipboardCopy className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
                    <span>Copy Incident MD</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => exportStixBundle(result)}
                className="hx-panel inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
              >
                <FileJson className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
                <span>STIX 2.1 IOC</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] font-bold uppercase tracking-wider text-[var(--hx-muted)] mr-1">
                Train NB:
              </span>
              <button
                type="button"
                onClick={() => onTrainSample(result.rawText, 'ham')}
                className={`inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg border px-3 py-1 text-xs sm:text-[11px] font-semibold transition-all cursor-pointer ${
                  trainedThisScan === 'ham'
                    ? 'border-[#10b981]/60 bg-[#10b981]/20 text-[#10b981]'
                    : 'border-[var(--hx-border)] bg-[var(--hx-surface-2)] text-[var(--hx-text-soft)] hover:border-[#10b981]/45 hover:text-[#10b981]'
                }`}
              >
                <ThumbsUp className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                <span>{trainedThisScan === 'ham' ? 'Trained Safe' : 'Safe'}</span>
              </button>
              <button
                type="button"
                onClick={() => onTrainSample(result.rawText, 'spam')}
                className={`inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg border px-3 py-1 text-xs sm:text-[11px] font-semibold transition-all cursor-pointer ${
                  trainedThisScan === 'spam'
                    ? 'border-[#f43f5e]/60 bg-[#f43f5e]/20 text-[#f43f5e]'
                    : 'border-[var(--hx-border)] bg-[var(--hx-surface-2)] text-[var(--hx-text-soft)] hover:border-[#f43f5e]/45 hover:text-[#f43f5e]'
                }`}
              >
                <ThumbsDown className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                <span>{trainedThisScan === 'spam' ? 'Trained Spam' : 'Spam'}</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Modular Forensic Cards */}
      <div className="flex flex-col gap-4 p-4 sm:p-5">
        {/* Link Safety Verdict Banner & 6-Point Checklist */}
        {(result.channel === 'url' || result.channel === 'qr' || result.urls.length > 0) && (() => {
          const primaryUrl = result.urls[0];
          const isUnsafe = result.riskScore >= 55;
          const isCaution = !isUnsafe && result.riskScore >= 25;
          const bannerClasses = isUnsafe
            ? 'border-[#f43f5e]/50 bg-[#f43f5e]/10'
            : isCaution
            ? 'border-[#f59e0b]/45 bg-[#f59e0b]/10'
            : 'border-[#10b981]/45 bg-[#10b981]/10';
          const titleColor = isUnsafe
            ? 'text-[#f43f5e]'
            : isCaution
            ? 'text-[#d97706]'
            : 'text-[#10b981]';
          const safetyLabel = isUnsafe
            ? 'UNSAFE LINK — Do Not Open'
            : isCaution
            ? 'CAUTION — Verify Before Opening'
            : 'SAFE LINK — Appears Safe to Visit';
          const safetySub = isUnsafe
            ? 'High-risk phishing, lookalike domain, or malicious link indicators detected.'
            : isCaution
            ? 'Unencrypted HTTP, blind shortener, or unverified domain traits found.'
            : primaryUrl?.isVerifiedOfficial
            ? `Verified official HTTPS domain (${primaryUrl.registrableDomain}).`
            : 'HTTPS & structural checks passed with no known phishing or homoglyph patterns.';

          const checks = primaryUrl
            ? [
                { label: 'HTTPS Transport', ok: primaryUrl.protocol === 'https:' },
                {
                  label: 'No Punycode / Homoglyph',
                  ok: !primaryUrl.isPunycode && !primaryUrl.homoglyphSkeletonHost,
                },
                { label: 'Named Domain (Not IP)', ok: !primaryUrl.isIpAddress },
                { label: 'Standard TLD', ok: !primaryUrl.isSuspiciousTld },
                { label: 'No Brand Impersonation', ok: !primaryUrl.hasBrandImpersonation },
                { label: 'Direct URL (Not Shortened)', ok: !primaryUrl.isShortener },
              ]
            : [];

          return (
            <div className={`rounded-xl border p-4 ${bannerClasses}`}>
              <div className="flex items-start gap-2.5">
                {isUnsafe ? (
                  <ShieldX className="mt-0.5 h-5 w-5 shrink-0 text-[#f43f5e]" />
                ) : isCaution ? (
                  <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#f59e0b]" />
                ) : (
                  <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-[#10b981]" />
                )}
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`font-mono text-xs font-bold tracking-wide ${titleColor}`}>
                      {safetyLabel}
                    </span>
                    {primaryUrl?.isVerifiedOfficial && (
                      <span className="rounded border border-[#10b981]/40 bg-[#10b981]/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#10b981]">
                        OFFICIAL DOMAIN
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-xs text-[var(--hx-text-soft)]">{safetySub}</p>
                </div>
              </div>

              {checks.length > 0 && (
                <div className="mt-3 grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                  {checks.map((chk) => (
                    <div
                      key={chk.label}
                      className="hx-inset flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-mono text-[10px]"
                    >
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                          chk.ok ? 'bg-[#10b981]' : 'bg-[#f43f5e]'
                        }`}
                      />
                      <span className={chk.ok ? 'text-[var(--hx-text-soft)]' : 'text-[#f43f5e]'}>
                        {chk.label}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })()}

        {/* Email Header Authentication Telemetry */}
        {result.emailHeaders?.hasHeaders && (
          <div className="hx-inset rounded-xl p-3.5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <MailCheck className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--hx-text)]">
                  Email Header &amp; Auth Inspector
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] font-bold uppercase">
                <span className={`rounded border px-2 py-0.5 ${authBadgeStyle(result.emailHeaders.spf)}`}>
                  SPF: {result.emailHeaders.spf}
                </span>
                <span className={`rounded border px-2 py-0.5 ${authBadgeStyle(result.emailHeaders.dkim)}`}>
                  DKIM: {result.emailHeaders.dkim}
                </span>
                <span className={`rounded border px-2 py-0.5 ${authBadgeStyle(result.emailHeaders.dmarc)}`}>
                  DMARC: {result.emailHeaders.dmarc}
                </span>
                <span className="hx-panel rounded px-2 py-0.5 text-[var(--hx-text-soft)] tabular-nums">
                  {result.emailHeaders.receivedHops} Hop{result.emailHeaders.receivedHops === 1 ? '' : 's'}
                </span>
              </div>
            </div>

            <div className="grid gap-1.5 font-mono text-[11px] text-[var(--hx-muted)] sm:grid-cols-3">
              <div className="truncate">
                From: <span className="text-[var(--hx-mono)]">{result.emailHeaders.fromAddress ?? '—'}</span>
              </div>
              <div className="truncate">
                Reply-To:{' '}
                <span
                  className={
                    result.emailHeaders.fromReplyToMismatch
                      ? 'text-[#f43f5e] font-semibold'
                      : 'text-[var(--hx-mono)]'
                  }
                >
                  {result.emailHeaders.replyToAddress ?? '—'}
                </span>
              </div>
              <div className="truncate">
                Return-Path:{' '}
                <span
                  className={
                    result.emailHeaders.fromReturnPathMismatch
                      ? 'text-[#d97706] font-semibold'
                      : 'text-[var(--hx-mono)]'
                  }
                >
                  {result.emailHeaders.returnPathAddress ?? '—'}
                </span>
              </div>
            </div>
          </div>
        )}

        {/* Unicode Homoglyph / Punycode Normalization Alert */}
        {result.homoglyphs.hasConfusables && (
          <div className="rounded-xl border border-[#f59e0b]/40 bg-[#f59e0b]/10 p-3.5">
            <div className="flex items-start gap-2.5">
              <Languages className="mt-0.5 h-4 w-4 shrink-0 text-[#f59e0b]" />
              <div className="min-w-0 flex-1 space-y-1 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-bold text-[#d97706]">
                    Unicode / Homoglyph Normalization Detected
                  </span>
                  {result.homoglyphs.scriptsDetected.length > 0 && (
                    <span className="hx-inset rounded px-1.5 py-0.5 font-mono text-[10px] text-[#d97706]">
                      Scripts: {result.homoglyphs.scriptsDetected.join(' + ')}
                    </span>
                  )}
                </div>
                {result.homoglyphs.decodedUnicodeHost && (
                  <p className="font-mono text-[11px] text-[var(--hx-text)] break-all">
                    Decoded Punycode Host:{' '}
                    <span className="text-[#d97706] font-semibold">
                      {result.homoglyphs.decodedUnicodeHost}
                    </span>
                  </p>
                )}
                {result.homoglyphs.skeletonText && (
                  <p className="font-mono text-[11px] text-[var(--hx-text-soft)] break-words">
                    ASCII Skeleton: {result.homoglyphs.skeletonText}
                  </p>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Annotated Threat View */}
        <div className="hx-inset rounded-xl p-3.5 sm:p-4">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--hx-text)]">
                Annotated Threat View
              </span>
              <span className="hx-panel rounded px-1.5 py-0.5 font-mono text-[10px] text-[var(--hx-muted)]">
                Tap highlights
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setWrapLines((w) => !w)}
                className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 font-mono text-[11px] text-[var(--hx-text-soft)] hover:border-[var(--hx-accent)] cursor-pointer"
              >
                <WrapText className="h-3 w-3 text-[var(--hx-accent)]" />
                <span>{wrapLines ? 'Wrap' : 'Scroll'}</span>
              </button>

              <button
                type="button"
                onClick={() => setDefangUrlsInView((v) => !v)}
                className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 font-mono text-[11px] text-[var(--hx-text-soft)] hover:border-[var(--hx-accent)] cursor-pointer"
              >
                {defangUrlsInView ? (
                  <>
                    <Eye className="h-3 w-3 text-[#10b981]" />
                    <span>hxxp:// Defanged</span>
                  </>
                ) : (
                  <>
                    <EyeOff className="h-3 w-3 text-[#f59e0b]" />
                    <span>Raw URL</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleCopyPayload}
                className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 font-mono text-[11px] text-[var(--hx-text-soft)] hover:border-[var(--hx-accent)] cursor-pointer"
              >
                {copiedPayload ? (
                  <>
                    <Check className="h-3 w-3 text-[#10b981]" />
                    <span className="text-[#10b981]">Copied</span>
                  </>
                ) : (
                  <>
                    <ClipboardCopy className="h-3 w-3 text-[var(--hx-accent)]" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          <div
            className={`hx-card rounded-lg p-3 font-mono text-[12.5px] leading-relaxed text-[var(--hx-mono)] ${
              wrapLines ? 'whitespace-pre-wrap break-words' : 'hx-scroll-x whitespace-pre'
            }`}
          >
            {result.subject && (
              <div className="mb-2 border-b border-[var(--hx-border)] pb-1.5 text-xs text-[var(--hx-muted)]">
                <span className="font-semibold text-[var(--hx-accent)]">SUBJECT:</span>{' '}
                {result.subject}
              </div>
            )}
            {result.sender && (
              <div className="mb-2 border-b border-[var(--hx-border)] pb-1.5 text-xs text-[var(--hx-muted)]">
                <span className="font-semibold text-[var(--hx-accent)]">SENDER:</span>{' '}
                {result.sender}
              </div>
            )}
            {annotatedSegments.map((seg) =>
              seg.kind === 'plain' ? (
                <span key={seg.key}>{seg.text}</span>
              ) : (
                <button
                  key={seg.key}
                  type="button"
                  onMouseEnter={() =>
                    setSelectedSpanState({ scanId: result.id, span: seg.span })
                  }
                  onClick={() =>
                    setSelectedSpanState({ scanId: result.id, span: seg.span })
                  }
                  className={`mx-0.5 inline rounded px-1 py-0.5 text-left font-mono text-[12.5px] transition-all cursor-pointer ${getHighlightStyle(
                    seg.span,
                    selectedSpan?.id === seg.span.id
                  )}`}
                >
                  {seg.displayText}
                </button>
              )
            )}
          </div>

          {selectedSpan && (
            <div className="mt-2.5 flex flex-wrap items-start justify-between gap-2 rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] px-3 py-2">
              <div className="flex items-start gap-2">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--hx-accent)]" />
                <div>
                  <p className="text-xs font-semibold text-[var(--hx-text)]">
                    Flagged Token:{' '}
                    <span className="font-mono text-[var(--hx-accent)]">
                      {selectedSpan.isUrl && defangUrlsInView
                        ? defangUrl(selectedSpan.text)
                        : selectedSpan.text}
                    </span>
                  </p>
                  <p className="text-[11px] text-[var(--hx-text-soft)]">{selectedSpan.reason}</p>
                </div>
              </div>
              <span className="hx-card rounded px-2 py-0.5 font-mono text-[11px] font-semibold text-[var(--hx-accent)] tabular-nums">
                {selectedSpan.weight > 0 ? `+${selectedSpan.weight} pts` : 'Inspected'}
              </span>
            </div>
          )}
        </div>

        {/* Safe URL & Domain Inspection Cards */}
        {result.urls.length > 0 && (
          <div className="hx-inset rounded-xl p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Globe className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
                <span className="text-[11px] font-bold uppercase tracking-wider text-[var(--hx-text)]">
                  Safe URL &amp; Domain Breakdown (Non-Navigable)
                </span>
              </div>
              <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[var(--hx-muted)]">
                <Lock className="h-3 w-3 text-[#10b981]" />
                Links Disabled
              </span>
            </div>

            <div className="space-y-2.5">
              {result.urls.map((u, idx) => {
                const domainKey = u.registrableDomain;
                const intel = domainKey ? intelByDomain[domainKey] : undefined;

                return (
                  <div key={`${u.raw}-${idx}`} className="hx-card rounded-lg p-3">
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2.5">
                      <div className="min-w-0 flex-1">
                        <p className="break-all font-mono text-xs font-semibold text-[var(--hx-mono)]">
                          {u.defanged}
                        </p>
                        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[var(--hx-muted)] tabular-nums">
                          <span>
                            Domain:{' '}
                            <strong className="text-[var(--hx-text-soft)]">
                              {u.registrableDomain || 'N/A'}
                            </strong>
                          </span>
                          <span>
                            TLD: <strong className="text-[var(--hx-text-soft)]">.{u.tld || '-'}</strong>
                          </span>
                          <span>
                            Subdomains:{' '}
                            <strong className="text-[var(--hx-text-soft)]">{u.subdomainCount}</strong>
                          </span>
                          {u.decodedUnicodeHost && (
                            <span className="text-[#d97706]">
                              Unicode: <strong>{u.decodedUnicodeHost}</strong>
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`inline-flex min-h-[32px] items-center rounded border px-2.5 py-0.5 font-mono text-[11px] font-bold tabular-nums ${
                            u.allowlisted || u.isVerifiedOfficial
                              ? 'border-[#10b981]/40 bg-[#10b981]/15 text-[#10b981]'
                              : u.riskScore >= 50
                              ? 'border-[#f43f5e]/45 bg-[#f43f5e]/15 text-[#f43f5e]'
                              : u.riskScore >= 20
                              ? 'border-[#f59e0b]/45 bg-[#f59e0b]/15 text-[#d97706]'
                              : 'border-[#10b981]/35 bg-[#10b981]/10 text-[#10b981]'
                          }`}
                        >
                          {u.allowlisted
                            ? 'TRUSTED'
                            : u.isVerifiedOfficial
                            ? 'OFFICIAL'
                            : `Risk ${u.riskScore}`}
                        </span>

                        {u.registrableDomain && !u.isIpAddress && (
                          <button
                            type="button"
                            onClick={() => handleRunDomainIntel(u.registrableDomain, u.raw)}
                            disabled={intel?.status === 'loading'}
                            className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded px-2.5 py-1 text-xs sm:text-[10px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer disabled:opacity-50"
                          >
                            <Radar className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
                            <span>{intel?.status === 'loading' ? 'Querying...' : 'Live Intel'}</span>
                          </button>
                        )}

                        {!u.allowlisted && u.registrableDomain && !u.isIpAddress && (
                          <button
                            type="button"
                            onClick={() => onAddAllowlistDomain(u.registrableDomain)}
                            className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1 rounded px-2.5 py-1 text-xs sm:text-[10px] font-semibold text-[var(--hx-accent)] cursor-pointer"
                          >
                            <Plus className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                            <span>Allowlist</span>
                          </button>
                        )}
                      </div>
                    </div>

                    {u.flags.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {u.flags.map((flag) => (
                          <span
                            key={flag}
                            className="rounded border border-[#f43f5e]/30 bg-[#f43f5e]/10 px-2 py-0.5 text-[10px] font-medium text-[#e11d48]"
                          >
                            {flag}
                          </span>
                        ))}
                      </div>
                    )}

                    {intel && intel.status === 'done' && (
                      <div className="hx-inset mt-2.5 rounded-lg p-2.5 font-mono text-[11px] space-y-1">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[var(--hx-text-soft)] tabular-nums">
                          {intel.ageDays !== undefined && (
                            <span
                              className={
                                intel.isNewlyRegistered ? 'text-[#f43f5e] font-semibold' : 'text-[#10b981]'
                              }
                            >
                              Domain Age: {intel.ageDays}d{' '}
                              {intel.isNewlyRegistered ? '(NEWLY REGISTERED)' : ''}
                            </span>
                          )}
                          {intel.registrar && (
                            <span className="text-[var(--hx-muted)]">Registrar: {intel.registrar}</span>
                          )}
                          {intel.hasSpf !== undefined && (
                            <span className={intel.hasSpf ? 'text-[#10b981]' : 'text-[#d97706]'}>
                              SPF Record: {intel.hasSpf ? 'Present' : 'Missing'}
                            </span>
                          )}
                          {intel.mxRecords && (
                            <span className="text-[var(--hx-muted)]">
                              MX: {intel.mxRecords.length > 0 ? `${intel.mxRecords.length} record(s)` : 'None'}
                            </span>
                          )}
                          {intel.safeBrowsingMatch && (
                            <span className="text-[var(--hx-accent)]">
                              Safe Browsing: {intel.safeBrowsingMatch}
                            </span>
                          )}
                          {intel.vtMaliciousCount !== undefined && (
                            <span
                              className={
                                intel.vtMaliciousCount > 0 ? 'text-[#f43f5e]' : 'text-[#10b981]'
                              }
                            >
                              VirusTotal Malicious: {intel.vtMaliciousCount}
                            </span>
                          )}
                          {intel.urlhausThreat && (
                            <span className="text-[#d97706]">URLhaus: {intel.urlhausThreat}</span>
                          )}
                        </div>
                        {intel.errors.length > 0 && (
                          <p className="text-[10px] text-[var(--hx-muted)]">{intel.errors.join(' | ')}</p>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Signal Breakdown Bars + Naive Bayes Telemetry */}
        <div className="grid gap-3.5 lg:grid-cols-2">
          <div className="hx-inset rounded-xl p-4">
            <h3 className="mb-3 text-[11px] font-bold uppercase tracking-wider text-[var(--hx-text)]">
              Signal Breakdown
            </h3>
            <div className="space-y-3">
              {result.categoryBreakdown.map((cat) => {
                const barColor =
                  cat.score >= 65
                    ? 'bg-[#f43f5e]'
                    : cat.score >= 30
                    ? 'bg-[#f59e0b]'
                    : 'bg-[var(--hx-accent)]';
                return (
                  <div key={cat.category}>
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="font-medium text-[var(--hx-text-soft)]">{cat.label}</span>
                      <span className="font-mono text-[11px] text-[var(--hx-mono)] tabular-nums">
                        {cat.score}%{' '}
                        <span className="text-[var(--hx-subtle)]">
                          (+{cat.rawPoints} pts • {cat.signalCount})
                        </span>
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--hx-surface-2)]">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${barColor}`}
                        style={{ width: `${cat.score}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="hx-inset rounded-xl p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-1.5">
                <Brain className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
                <h3 className="text-[11px] font-bold uppercase tracking-wider text-[var(--hx-text)]">
                  Naive Bayes + TF-IDF Engine
                </h3>
              </div>
              <span className="font-mono text-xs font-bold text-[var(--hx-accent)] tabular-nums">
                {(result.statistical.spamProbability * 100).toFixed(1)}% Spam Prob
              </span>
            </div>

            <div className="mb-3 h-2 w-full overflow-hidden rounded-full bg-[var(--hx-surface-2)]">
              <div
                className={`h-full rounded-full transition-all duration-500 ${
                  result.statistical.spamProbability >= 0.7
                    ? 'bg-[#f43f5e]'
                    : result.statistical.spamProbability >= 0.45
                    ? 'bg-[#f59e0b]'
                    : 'bg-[#10b981]'
                }`}
                style={{ width: `${Math.round(result.statistical.spamProbability * 100)}%` }}
              />
            </div>

            <div className="space-y-2 text-[11px]">
              <div>
                <span className="text-[var(--hx-muted)]">Top Spam-Leaning Tokens: </span>
                {result.statistical.topSpamTokens.length > 0 ? (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {result.statistical.topSpamTokens.map((t) => (
                      <span
                        key={t.token}
                        className="rounded border border-[#f43f5e]/30 bg-[#f43f5e]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#e11d48] tabular-nums"
                      >
                        {t.token} (+{t.spamLogRatio.toFixed(1)})
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="font-mono text-[var(--hx-subtle)]">None significant</span>
                )}
              </div>

              <div>
                <span className="text-[var(--hx-muted)]">Top Ham-Leaning Tokens: </span>
                {result.statistical.topHamTokens.length > 0 ? (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {result.statistical.topHamTokens.map((t) => (
                      <span
                        key={t.token}
                        className="rounded border border-[#10b981]/30 bg-[#10b981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#10b981] tabular-nums"
                      >
                        {t.token} ({t.spamLogRatio.toFixed(1)})
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="font-mono text-[var(--hx-subtle)]">None significant</span>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Triggered Forensic Signals List */}
        {result.signals.length > 0 && (
          <div className="hx-inset rounded-xl p-4">
            <h3 className="mb-2.5 text-[11px] font-bold uppercase tracking-wider text-[var(--hx-text)]">
              Triggered Forensic Signals ({result.signals.length})
            </h3>
            <div className="max-h-[210px] space-y-2 overflow-y-auto pr-1">
              {result.signals.map((sig) => (
                <div
                  key={sig.id}
                  className="hx-card flex items-start justify-between gap-3 rounded-lg px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--hx-text)]">{sig.label}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${getSignalBadgeStyle(
                          sig.severity
                        )}`}
                      >
                        {sig.severity}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-[var(--hx-muted)]">
                      {sig.description}
                    </p>
                  </div>
                  <span
                    className={`shrink-0 rounded border px-2 py-0.5 font-mono text-xs font-bold tabular-nums ${
                      sig.weight < 0
                        ? 'border-[#10b981]/40 bg-[#10b981]/15 text-[#10b981]'
                        : 'border-[var(--hx-border)] bg-[var(--hx-surface-2)] text-[var(--hx-mono)]'
                    }`}
                  >
                    {sig.weight > 0 ? `+${sig.weight}` : sig.weight}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Actionable Guidance */}
        <div className={`rounded-xl border p-4 ${theme.border} ${theme.bg}`}>
          <h3 className={`mb-2 text-[11px] font-bold uppercase tracking-wider ${theme.text}`}>
            Actionable Defensive Guidance
          </h3>
          <ul className="space-y-1.5">
            {result.recommendations.map((rec, i) => (
              <li key={i} className="flex items-start gap-2 text-xs text-[var(--hx-text)]">
                <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${theme.bar}`} />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
};
