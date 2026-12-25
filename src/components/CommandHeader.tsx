import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  Cpu,
  Palette,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { HexShieldThemeId, THEME_OPTIONS } from '../data/themes';

interface CommandHeaderProps {
  totalScans: number;
  flaggedThreats: number;
  vocabSize: number;
  customTrainedCount: number;
  theme: HexShieldThemeId;
  onThemeChange: (theme: HexShieldThemeId) => void;
}

export const CommandHeader: React.FC<CommandHeaderProps> = ({
  totalScans,
  flaggedThreats,
  vocabSize,
  customTrainedCount,
  theme,
  onThemeChange,
}) => {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, []);

  const currentTheme = THEME_OPTIONS.find((t) => t.id === theme) ?? THEME_OPTIONS[0];

  return (
    <header
      className="hx-safe-header sticky top-0 z-30 border-b border-[var(--hx-border)] backdrop-blur-md"
      style={{ backgroundColor: 'color-mix(in srgb, var(--hx-bg) 90%, transparent)' }}
    >
      <div className="mx-auto flex max-w-[1480px] items-center justify-between gap-2.5 px-3 py-2.5 sm:px-6 sm:py-3">
        {/* Brand & Engine Mode */}
        <div className="flex min-w-0 items-center gap-2.5 sm:gap-3.5">
          <div className="hx-card relative flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border-[var(--hx-border-strong)]">
            <ShieldCheck className="h-5 w-5 text-[var(--hx-accent)]" />
            <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-[#10b981] ring-2 ring-[var(--hx-bg)]" />
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="hx-fluid-title shrink-0 font-bold tracking-tight text-[var(--hx-text)]">
                Hex<span className="text-[var(--hx-accent)]">Shield</span>
              </h1>
              <span className="hx-panel hidden lg:inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-0.5 font-mono text-[11px] font-medium text-[var(--hx-accent)]">
                <Cpu className="h-3 w-3" />
                Hybrid Heuristic + NB Engine
              </span>
            </div>
            <p className="hidden md:block truncate text-xs text-[var(--hx-muted)]">
              Modular Threat Intelligence Console •{' '}
              <span className="font-mono text-[var(--hx-mono)] tabular-nums">{vocabSize}</span>{' '}
              TF-IDF terms
              {customTrainedCount > 0 ? (
                <span className="font-mono text-[#10b981] tabular-nums">
                  {' '}
                  (+{customTrainedCount} calibrated)
                </span>
              ) : null}
            </p>
            <p className="md:hidden truncate font-mono text-[11px] text-[var(--hx-muted)] tabular-nums">
              NB Engine • {vocabSize} terms
            </p>
          </div>
        </div>

        {/* Telemetry & Theme Switcher */}
        <div className="flex shrink-0 items-center gap-1.5 sm:gap-2.5">
          <div
            className="hx-card flex min-h-[44px] sm:min-h-[36px] items-center gap-1.5 rounded-lg px-2.5 py-1.5"
            title="Total scans run in this session"
          >
            <Activity className="h-3.5 w-3.5 shrink-0 text-[var(--hx-accent)]" />
            <div className="flex items-baseline gap-1">
              <span className="hidden md:inline text-[11px] uppercase tracking-wider text-[var(--hx-muted)]">
                Scans
              </span>
              <span className="font-mono text-xs sm:text-sm font-semibold text-[var(--hx-text)] tabular-nums">
                {totalScans}
              </span>
            </div>
          </div>

          <div
            className="hx-card flex min-h-[44px] sm:min-h-[36px] items-center gap-1.5 rounded-lg px-2.5 py-1.5"
            title="Flagged threats"
          >
            <ShieldAlert
              className={`h-3.5 w-3.5 shrink-0 ${
                flaggedThreats > 0 ? 'text-[#f43f5e]' : 'text-[var(--hx-muted)]'
              }`}
            />
            <div className="flex items-baseline gap-1">
              <span className="hidden md:inline text-[11px] uppercase tracking-wider text-[var(--hx-muted)]">
                Flagged
              </span>
              <span
                className={`font-mono text-xs sm:text-sm font-semibold tabular-nums ${
                  flaggedThreats > 0 ? 'text-[#f43f5e]' : 'text-[var(--hx-text)]'
                }`}
              >
                {flaggedThreats}
              </span>
            </div>
          </div>

          {/* Theme Switcher Dropdown */}
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              aria-label={`Change theme (${currentTheme.name})`}
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((o) => !o)}
              className="hx-panel inline-flex min-h-[44px] min-w-[44px] sm:min-h-[36px] sm:min-w-0 items-center justify-center gap-2 rounded-lg px-2.5 sm:px-3 py-1.5 text-xs font-semibold text-[var(--hx-text)] hover:border-[var(--hx-accent)] cursor-pointer"
            >
              <Palette className="h-4 w-4 sm:h-3.5 sm:w-3.5 text-[var(--hx-accent)]" />
              <span className="hidden sm:inline">{currentTheme.name}</span>
              <span className="hidden xs:flex sm:flex items-center -space-x-1">
                {currentTheme.swatches.map((hex, i) => (
                  <span
                    key={i}
                    className="h-2.5 w-2.5 rounded-full ring-1 ring-[var(--hx-border)]"
                    style={{ backgroundColor: hex }}
                  />
                ))}
              </span>
              <ChevronDown className="h-3.5 w-3.5 text-[var(--hx-muted)]" />
            </button>

            {menuOpen && (
              <div className="hx-card absolute right-0 mt-2 w-64 max-w-[calc(100vw-1.5rem)] rounded-xl p-1.5 z-50">
                <div className="px-2.5 py-1.5 text-[10px] font-bold uppercase tracking-wider text-[var(--hx-subtle)]">
                  Console Theme
                </div>
                <div className="space-y-1">
                  {THEME_OPTIONS.map((opt) => {
                    const selected = opt.id === theme;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => {
                          onThemeChange(opt.id);
                          setMenuOpen(false);
                        }}
                        className={`flex min-h-[44px] w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors cursor-pointer ${
                          selected
                            ? 'bg-[var(--hx-accent-soft)] text-[var(--hx-text)]'
                            : 'text-[var(--hx-text-soft)] hover:bg-[var(--hx-surface-2)]'
                        }`}
                      >
                        <div className="flex items-center gap-2.5">
                          <span className="flex items-center -space-x-1">
                            {opt.swatches.map((hex, idx) => (
                              <span
                                key={idx}
                                className="h-3 w-3 rounded-full ring-1 ring-black/20"
                                style={{ backgroundColor: hex }}
                              />
                            ))}
                          </span>
                          <div>
                            <div className="text-xs font-semibold leading-tight">{opt.name}</div>
                            <div className="text-[10px] text-[var(--hx-muted)]">{opt.subtitle}</div>
                          </div>
                        </div>
                        {selected && <Check className="h-3.5 w-3.5 text-[var(--hx-accent)]" />}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
};
