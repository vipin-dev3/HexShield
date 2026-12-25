import React, { useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  FileCode2,
  Mail,
  MessageSquare,
  Play,
  RotateCcw,
  Sparkles,
  Upload,
  Zap,
} from 'lucide-react';
import { SamplePreset } from '../../types/threat';
import { extractUrlsWithOffsets } from '../../engine/spamAnalyzer';
import { parseRawEml } from '../../engine/emlParser';
import { SAMPLE_EML_FILE } from '../../data/samplePresets';

interface MessageEmailModuleProps {
  channel: 'sms' | 'email';
  onChannelChange: (channel: 'sms' | 'email') => void;
  text: string;
  onTextChange: (val: string) => void;
  sender: string;
  onSenderChange: (val: string) => void;
  subject: string;
  onSubjectChange: (val: string) => void;
  rawHeaders: string;
  onRawHeadersChange: (val: string) => void;
  liveScan: boolean;
  onLiveScanChange: (val: boolean) => void;
  isScanning: boolean;
  onAnalyze: () => void;
  onClear: () => void;
  presets: SamplePreset[];
  activePresetId: string | null;
  onSelectPreset: (preset: SamplePreset) => void;
}

export const MessageEmailModule: React.FC<MessageEmailModuleProps> = ({
  channel,
  onChannelChange,
  text,
  onTextChange,
  sender,
  onSenderChange,
  subject,
  onSubjectChange,
  rawHeaders,
  onRawHeadersChange,
  liveScan,
  onLiveScanChange,
  isScanning,
  onAnalyze,
  onClear,
  presets,
  activePresetId,
  onSelectPreset,
}) => {
  const emlFileRef = useRef<HTMLInputElement | null>(null);
  const [showHeadersBox, setShowHeadersBox] = useState(false);

  const detectedUrlCount = useMemo(() => extractUrlsWithOffsets(text).length, [text]);
  const relevantPresets = useMemo(
    () => presets.filter((p) => p.channel === 'sms' || p.channel === 'email'),
    [presets]
  );

  const applyEmlContent = (rawEml: string) => {
    const parsed = parseRawEml(rawEml);
    onChannelChange('email');
    if (parsed.sender) onSenderChange(parsed.sender);
    if (parsed.subject) onSubjectChange(parsed.subject);
    onRawHeadersChange(parsed.rawHeaders);
    onTextChange(parsed.bodyText);
    setShowHeadersBox(true);
  };

  const handleEmlFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const raw = typeof reader.result === 'string' ? reader.result : '';
      if (raw) applyEmlContent(raw);
    };
    reader.readAsText(file);
    event.target.value = '';
  };

  return (
    <section className="hx-card min-w-0 flex flex-col rounded-2xl overflow-hidden">
      <div className="border-b border-[var(--hx-border)] px-4 py-3.5 sm:px-5 sm:py-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5 mb-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]">
              {channel === 'email' ? (
                <Mail className="h-4 w-4" />
              ) : (
                <MessageSquare className="h-4 w-4" />
              )}
            </div>
            <div className="min-w-0">
              <h2 className="hx-fluid-heading font-bold text-[var(--hx-text)]">
                Message &amp; Email Inspector
              </h2>
              <p className="text-xs text-[var(--hx-muted)]">
                Analyze SMS smishing, chat lures, and raw .eml authentication headers
              </p>
            </div>
          </div>

          <label className="hx-panel inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--hx-text-soft)] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={liveScan}
              onChange={(e) => onLiveScanChange(e.target.checked)}
              className="sr-only"
            />
            <span
              className={`relative inline-flex h-4 w-7 items-center rounded-full transition-colors ${
                liveScan ? 'bg-[var(--hx-accent)]' : 'bg-[#475569]'
              }`}
            >
              <span
                className={`inline-block h-3 w-3 transform rounded-full bg-white transition-transform ${
                  liveScan ? 'translate-x-3.5' : 'translate-x-0.5'
                }`}
              />
            </span>
            <Zap
              className={`h-3 w-3 ${
                liveScan ? 'text-[var(--hx-accent)]' : 'text-[var(--hx-muted)]'
              }`}
            />
            <span>Live Scan</span>
          </label>
        </div>

        {/* Sub-channel toggle */}
        <div className="hx-inset grid grid-cols-2 gap-1.5 rounded-xl p-1">
          <button
            type="button"
            onClick={() => onChannelChange('sms')}
            className={`flex min-h-[44px] sm:min-h-[36px] items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-all cursor-pointer ${
              channel === 'sms'
                ? 'border border-[var(--hx-border-strong)] bg-[var(--hx-surface)] text-[var(--hx-accent)]'
                : 'border border-transparent text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
            }`}
          >
            <MessageSquare className="h-3.5 w-3.5" />
            <span>SMS / Chat</span>
          </button>
          <button
            type="button"
            onClick={() => onChannelChange('email')}
            className={`flex min-h-[44px] sm:min-h-[36px] items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-all cursor-pointer ${
              channel === 'email'
                ? 'border border-[var(--hx-border-strong)] bg-[var(--hx-surface)] text-[var(--hx-accent)]'
                : 'border border-transparent text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
            }`}
          >
            <Mail className="h-3.5 w-3.5" />
            <span>Email / .EML</span>
          </button>
        </div>
      </div>

      {/* Presets (horizontal scroll on mobile, wrap on sm+) */}
      <div className="border-b border-[var(--hx-border)] bg-[var(--hx-surface-inset)] px-4 py-3 sm:px-5">
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]">
          <Sparkles className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
          <span>Threat Samples</span>
        </div>
        <div className="hx-scroll-x flex sm:flex-wrap gap-2 pb-1">
          {relevantPresets.map((preset) => {
            const isActive = activePresetId === preset.id;
            const dotColor =
              preset.expectedTone === 'clean'
                ? 'bg-[#10b981]'
                : preset.expectedTone === 'suspicious'
                ? 'bg-[#f59e0b]'
                : 'bg-[#f43f5e]';

            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectPreset(preset)}
                className={`inline-flex min-h-[44px] sm:min-h-[32px] shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                  isActive
                    ? 'border-[var(--hx-accent)] bg-[var(--hx-accent-soft)] text-[var(--hx-text)]'
                    : 'border-[var(--hx-border)] bg-[var(--hx-surface)] text-[var(--hx-text-soft)] hover:text-[var(--hx-text)]'
                }`}
              >
                <span className={`h-2 w-2 rounded-full ${dotColor}`} />
                <span>{preset.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Inputs */}
      <div className="flex flex-1 flex-col gap-3.5 p-4 sm:p-5">
        <div className={`grid gap-3 ${channel === 'email' ? 'sm:grid-cols-2' : 'grid-cols-1'}`}>
          <div>
            <label
              htmlFor="msg-sender-input"
              className="mb-1 block text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]"
            >
              {channel === 'email' ? 'Sender Address' : 'Sender ID / Phone'}
            </label>
            <input
              id="msg-sender-input"
              type={channel === 'email' ? 'email' : 'text'}
              inputMode={channel === 'email' ? 'email' : 'text'}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={sender}
              onChange={(e) => onSenderChange(e.target.value)}
              placeholder={
                channel === 'email'
                  ? 'e.g. security-alert@chase-verify-support.xyz'
                  : 'e.g. NORTHWIND or +44-7700-900412'
              }
              className="hx-inset min-h-[44px] w-full rounded-xl px-3 py-2 font-mono text-base sm:text-xs text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
            />
          </div>
          {channel === 'email' && (
            <div>
              <label
                htmlFor="msg-subject-input"
                className="mb-1 block text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]"
              >
                Subject Line
              </label>
              <input
                id="msg-subject-input"
                type="text"
                value={subject}
                onChange={(e) => onSubjectChange(e.target.value)}
                placeholder="e.g. ACTION REQUIRED: Account Suspended"
                className="hx-inset min-h-[44px] w-full rounded-xl px-3 py-2 text-base sm:text-xs text-[var(--hx-text)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
              />
            </div>
          )}
        </div>

        {channel === 'email' && (
          <div className="hx-inset rounded-xl p-2.5 sm:p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                aria-expanded={showHeadersBox}
                onClick={() => setShowHeadersBox((v) => !v)}
                className="inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-accent)] cursor-pointer"
              >
                <FileCode2 className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
                <span>
                  Raw Email Headers &amp; SPF/DKIM/DMARC{' '}
                  {rawHeaders.trim() ? '(Attached)' : '(Optional)'}
                </span>
                {showHeadersBox ? (
                  <ChevronUp className="h-3.5 w-3.5" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" />
                )}
              </button>

              <div className="flex flex-wrap items-center gap-1.5">
                <input
                  ref={emlFileRef}
                  type="file"
                  accept=".eml,.txt"
                  onChange={handleEmlFileUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => emlFileRef.current?.click()}
                  className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs sm:text-[10px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
                >
                  <Upload className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
                  <span>Upload .EML</span>
                </button>
                <button
                  type="button"
                  onClick={() => applyEmlContent(SAMPLE_EML_FILE)}
                  className="hx-panel min-h-[44px] sm:min-h-[30px] rounded-lg px-2.5 py-1 text-xs sm:text-[10px] font-semibold text-[var(--hx-accent)] cursor-pointer"
                >
                  Load Sample .EML
                </button>
              </div>
            </div>

            {showHeadersBox && (
              <textarea
                rows={4}
                value={rawHeaders}
                onChange={(e) => onRawHeadersChange(e.target.value)}
                spellCheck={false}
                placeholder="Paste raw RFC-5322 headers (Authentication-Results, Reply-To, Return-Path, Received...)"
                className="hx-card mt-2 w-full resize-y rounded-lg p-2.5 font-mono text-base sm:text-[11px] leading-relaxed text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
              />
            )}
          </div>
        )}

        <div className="flex flex-1 flex-col">
          <div className="mb-1.5 flex items-center justify-between">
            <label
              htmlFor="msg-body-input"
              className="text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]"
            >
              {channel === 'email' ? 'Email Body Content' : 'SMS / Chat Message Payload'}
            </label>
            <div className="flex items-center gap-3 font-mono text-[11px] text-[var(--hx-muted)] tabular-nums">
              <span>{text.length} chars</span>
              <span className={detectedUrlCount > 0 ? 'text-[var(--hx-accent)]' : ''}>
                {detectedUrlCount} URL{detectedUrlCount === 1 ? '' : 's'}
              </span>
            </div>
          </div>

          <textarea
            id="msg-body-input"
            rows={6}
            value={text}
            onChange={(e) => onTextChange(e.target.value)}
            placeholder={
              channel === 'email'
                ? 'Paste suspicious email body here...'
                : 'Paste SMS or chat message here...'
            }
            className="hx-inset min-h-[156px] w-full flex-1 resize-y rounded-xl p-3.5 font-mono text-base sm:text-[13px] leading-relaxed text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <button
            type="button"
            onClick={onClear}
            className="hx-panel inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-[var(--hx-muted)] hover:text-[var(--hx-text)] cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Clear</span>
          </button>

          <button
            type="button"
            onClick={onAnalyze}
            disabled={!text.trim() || isScanning}
            className="inline-flex min-h-[44px] flex-1 sm:flex-initial items-center justify-center gap-2 rounded-xl px-5 py-2.5 text-xs font-bold uppercase tracking-wider transition-opacity disabled:opacity-45 cursor-pointer"
            style={{
              backgroundColor: 'var(--hx-accent)',
              color: 'var(--hx-accent-contrast)',
            }}
          >
            <Play className="h-3.5 w-3.5 fill-current" />
            <span>{isScanning ? 'Scanning...' : 'Analyze Threat'}</span>
          </button>
        </div>
      </div>
    </section>
  );
};
