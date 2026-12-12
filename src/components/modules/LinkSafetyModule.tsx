import React from 'react';
import { Link2, Play, RotateCcw, ShieldCheck, Sparkles } from 'lucide-react';
import { SamplePreset } from '../../types/threat';

interface LinkSafetyModuleProps {
  urlText: string;
  onUrlTextChange: (val: string) => void;
  onCheckLink: (url: string) => void;
  onClear: () => void;
  isScanning: boolean;
  autoVerifyLinkIntel: boolean;
  onAutoVerifyLinkIntelChange: (val: boolean) => void;
  urlPresets: SamplePreset[];
  activePresetId: string | null;
  onSelectPreset: (preset: SamplePreset) => void;
}

const QUICK_TEST_LINKS = [
  { label: 'Safe: GitHub Security', url: 'https://github.com/security', tone: 'safe' },
  { label: 'Safe: Google Sign-In', url: 'https://accounts.google.com/signin', tone: 'safe' },
  { label: 'Caution: bit.ly Shortlink', url: 'https://bit.ly/3xDemoLink', tone: 'caution' },
  { label: 'Unsafe: Direct IP Login', url: 'http://198.51.100.42/secure-login', tone: 'unsafe' },
];

export const LinkSafetyModule: React.FC<LinkSafetyModuleProps> = ({
  urlText,
  onUrlTextChange,
  onCheckLink,
  onClear,
  isScanning,
  autoVerifyLinkIntel,
  onAutoVerifyLinkIntelChange,
  urlPresets,
  activePresetId,
  onSelectPreset,
}) => {
  return (
    <section className="hx-card flex flex-col rounded-2xl overflow-hidden">
      <div className="border-b border-[var(--hx-border)] px-5 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]">
            <Link2 className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-[var(--hx-text)]">Link Safety Guard</h2>
            <p className="text-xs text-[var(--hx-muted)]">
              Paste any URL to verify whether it is safe, suspicious, or a phishing lure
            </p>
          </div>
        </div>
      </div>

      <div className="flex flex-col gap-4 p-5">
        {/* Paste URL Form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (urlText.trim()) onCheckLink(urlText.trim());
          }}
          className="space-y-3"
        >
          <div className="flex items-center justify-between">
            <label className="text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]">
              Target URL / Domain
            </label>
            <span className="font-mono text-[11px] text-[var(--hx-subtle)] tabular-nums">
              {urlText.length} chars
            </span>
          </div>

          <input
            type="text"
            value={urlText}
            onChange={(e) => onUrlTextChange(e.target.value)}
            onPaste={(e) => {
              const pasted = e.clipboardData.getData('text').trim();
              if (pasted) {
                e.preventDefault();
                onUrlTextChange(pasted);
                onCheckLink(pasted);
              }
            }}
            placeholder="Paste any link here (e.g. https://github.com or http://198.51.100.42/login)..."
            className="hx-inset w-full rounded-xl px-3.5 py-3 font-mono text-sm text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
          />

          <label className="flex items-center justify-between rounded-xl border border-[var(--hx-border)] bg-[var(--hx-surface-inset)] px-3.5 py-2.5 text-xs text-[var(--hx-text-soft)] cursor-pointer select-none">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[var(--hx-accent)]" />
              <span>Auto-verify live DNS &amp; RDAP domain age on paste</span>
            </div>
            <input
              type="checkbox"
              checked={autoVerifyLinkIntel}
              onChange={(e) => onAutoVerifyLinkIntelChange(e.target.checked)}
              className="accent-[var(--hx-accent)]"
            />
          </label>

          <div className="flex items-center justify-between gap-2 pt-1">
            <button
              type="button"
              onClick={onClear}
              className="hx-panel inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold text-[var(--hx-muted)] hover:text-[var(--hx-text)] cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Clear</span>
            </button>

            <button
              type="submit"
              disabled={!urlText.trim() || isScanning}
              className="inline-flex items-center gap-2 rounded-xl px-5 py-2.5 text-xs font-bold uppercase tracking-wider transition-opacity disabled:opacity-45 cursor-pointer"
              style={{
                backgroundColor: 'var(--hx-accent)',
                color: 'var(--hx-accent-contrast)',
              }}
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              <span>{isScanning ? 'Verifying Link...' : 'Check Link Safety'}</span>
            </button>
          </div>
        </form>

        {/* Quick Test Samples */}
        <div className="border-t border-[var(--hx-border)] pt-4 space-y-2.5">
          <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-[var(--hx-muted)]">
            <Sparkles className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
            <span>Quick Link Benchmarks</span>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {QUICK_TEST_LINKS.map((item) => {
              const dot =
                item.tone === 'safe'
                  ? 'bg-[#10b981]'
                  : item.tone === 'caution'
                  ? 'bg-[#f59e0b]'
                  : 'bg-[#f43f5e]';
              return (
                <button
                  key={item.label}
                  type="button"
                  onClick={() => onCheckLink(item.url)}
                  className="hx-panel inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-[var(--hx-text-soft)] hover:border-[var(--hx-accent)] hover:text-[var(--hx-text)] cursor-pointer"
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
                  <span>{item.label}</span>
                </button>
              );
            })}

            {urlPresets.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectPreset(preset)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium cursor-pointer ${
                  activePresetId === preset.id
                    ? 'border-[var(--hx-accent)] bg-[var(--hx-accent-soft)] text-[var(--hx-text)]'
                    : 'border-[var(--hx-border)] bg-[var(--hx-surface-2)] text-[var(--hx-text-soft)] hover:text-[var(--hx-text)]'
                }`}
              >
                <span className="h-1.5 w-1.5 rounded-full bg-[#f43f5e]" />
                <span>{preset.label}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
