import React, { useEffect, useState } from 'react';
import { SlidersHorizontal, X } from 'lucide-react';
import { WORKSPACE_MODULES, WorkspaceModuleId } from '../data/modules';

interface MobileNavBarProps {
  activeModule: WorkspaceModuleId;
  onSelectModule: (id: WorkspaceModuleId) => void;
  historyCount: number;
  activeRuleCount: number;
}

export const MobileNavBar: React.FC<MobileNavBarProps> = ({
  activeModule,
  onSelectModule,
  historyCount,
  activeRuleCount,
}) => {
  const [sheetOpen, setSheetOpen] = useState(false);

  const inspectModules = WORKSPACE_MODULES.filter((m) => m.group === 'inspect');
  const manageModules = WORKSPACE_MODULES.filter((m) => m.group === 'manage');
  const isManageActive = manageModules.some((m) => m.id === activeModule);

  useEffect(() => {
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSheetOpen(false);
    };
    if (sheetOpen) {
      document.addEventListener('keydown', handleEsc);
    }
    return () => document.removeEventListener('keydown', handleEsc);
  }, [sheetOpen]);

  return (
    <>
      {/* Governance & Telemetry Bottom Sheet (< md screens) */}
      {sheetOpen && (
        <div
          className="fixed inset-0 z-40 flex items-end bg-black/55 backdrop-blur-xs md:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Governance and telemetry modules"
          onClick={() => setSheetOpen(false)}
        >
          <div
            className="hx-card hx-safe-sheet w-full rounded-t-2xl border-b-0 p-4 space-y-3 overflow-y-auto"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mx-auto h-1 w-10 rounded-full bg-[var(--hx-border)]" />
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-bold text-[var(--hx-text)]">
                  Governance &amp; Telemetry
                </h2>
                <p className="text-xs text-[var(--hx-muted)]">
                  Allowlists, custom rules, scan history &amp; live connectors
                </p>
              </div>
              <button
                type="button"
                aria-label="Close menu"
                onClick={() => setSheetOpen(false)}
                className="hx-panel flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-[var(--hx-muted)] hover:text-[var(--hx-text)] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-2">
              {manageModules.map((mod) => {
                const active = activeModule === mod.id;
                const count = mod.id === 'policy-studio' ? activeRuleCount : historyCount;
                return (
                  <button
                    key={mod.id}
                    type="button"
                    onClick={() => {
                      onSelectModule(mod.id);
                      setSheetOpen(false);
                    }}
                    className={`flex min-h-[52px] w-full items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 text-left cursor-pointer ${
                      active
                        ? 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-text)]'
                        : 'border-[var(--hx-border)] bg-[var(--hx-surface-inset)] text-[var(--hx-text-soft)]'
                    }`}
                  >
                    <div className="flex items-center gap-3">
                      <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--hx-border)] bg-[var(--hx-surface)] text-[var(--hx-accent)]">
                        {mod.icon}
                      </span>
                      <div>
                        <div className="text-xs font-bold">{mod.title}</div>
                        <div className="text-[11px] text-[var(--hx-muted)]">{mod.subtitle}</div>
                      </div>
                    </div>
                    <span className="rounded-md border border-[var(--hx-border)] bg-[var(--hx-surface)] px-2 py-0.5 font-mono text-xs font-semibold text-[var(--hx-accent)] tabular-nums">
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Fixed Thumb-First Bottom Tab Bar (< md screens) */}
      <nav
        aria-label="Mobile module navigation"
        className="hx-safe-bottom-bar fixed inset-x-0 bottom-0 z-30 border-t border-[var(--hx-border)] backdrop-blur-md md:hidden"
        style={{ backgroundColor: 'color-mix(in srgb, var(--hx-surface) 94%, transparent)' }}
      >
        <div className="mx-auto grid max-w-md grid-cols-5 gap-1 pt-1.5">
          {inspectModules.map((mod) => {
            const active = activeModule === mod.id && !sheetOpen;
            return (
              <button
                key={mod.id}
                type="button"
                onClick={() => {
                  setSheetOpen(false);
                  onSelectModule(mod.id);
                }}
                className={`flex min-h-[46px] flex-col items-center justify-center gap-0.5 rounded-xl px-1 py-1 text-[10.5px] font-semibold transition-colors cursor-pointer ${
                  active
                    ? 'bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                    : 'text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                }`}
              >
                {mod.icon}
                <span className="truncate max-w-full">{mod.shortLabel}</span>
              </button>
            );
          })}

          <button
            type="button"
            aria-expanded={sheetOpen}
            onClick={() => setSheetOpen((o) => !o)}
            className={`relative flex min-h-[46px] flex-col items-center justify-center gap-0.5 rounded-xl px-1 py-1 text-[10.5px] font-semibold transition-colors cursor-pointer ${
              isManageActive || sheetOpen
                ? 'bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                : 'text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
            }`}
          >
            <SlidersHorizontal className="h-4 w-4" />
            <span>Console</span>
            {(activeRuleCount > 0 || historyCount > 0) && (
              <span className="absolute right-2 top-1 h-1.5 w-1.5 rounded-full bg-[var(--hx-accent)]" />
            )}
          </button>
        </div>
      </nav>
    </>
  );
};
