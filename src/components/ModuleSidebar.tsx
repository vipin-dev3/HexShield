import React from 'react';
import {
  History,
  Layers,
  Link2,
  Mail,
  QrCode,
  Sliders,
} from 'lucide-react';

export type WorkspaceModuleId =
  | 'link-guard'
  | 'message-email'
  | 'qr-lab'
  | 'batch-triage'
  | 'policy-studio'
  | 'history-intel';

interface ModuleSidebarProps {
  activeModule: WorkspaceModuleId;
  onSelectModule: (id: WorkspaceModuleId) => void;
  historyCount: number;
  activeRuleCount: number;
}

const MODULES: Array<{
  id: WorkspaceModuleId;
  title: string;
  subtitle: string;
  group: 'inspect' | 'manage';
  icon: React.ReactNode;
}> = [
  {
    id: 'link-guard',
    title: 'Link Safety Guard',
    subtitle: 'Instant URL safety check',
    group: 'inspect',
    icon: <Link2 className="h-4 w-4" />,
  },
  {
    id: 'message-email',
    title: 'Message & EML',
    subtitle: 'SMS, Email & SPF/DKIM',
    group: 'inspect',
    icon: <Mail className="h-4 w-4" />,
  },
  {
    id: 'qr-lab',
    title: 'QR Quishing Lab',
    subtitle: 'Decode QR screenshots',
    group: 'inspect',
    icon: <QrCode className="h-4 w-4" />,
  },
  {
    id: 'batch-triage',
    title: 'Batch Triage',
    subtitle: 'Bulk .txt / .csv scan',
    group: 'inspect',
    icon: <Layers className="h-4 w-4" />,
  },
  {
    id: 'policy-studio',
    title: 'Policy & Rules',
    subtitle: 'Allowlist, regex & weights',
    group: 'manage',
    icon: <Sliders className="h-4 w-4" />,
  },
  {
    id: 'history-intel',
    title: 'Log & Intel Hub',
    subtitle: 'Scans, APIs & extension',
    group: 'manage',
    icon: <History className="h-4 w-4" />,
  },
];

export const ModuleSidebar: React.FC<ModuleSidebarProps> = ({
  activeModule,
  onSelectModule,
  historyCount,
  activeRuleCount,
}) => {
  const renderButton = (mod: (typeof MODULES)[number]) => {
    const active = activeModule === mod.id;
    const badge =
      mod.id === 'policy-studio'
        ? activeRuleCount
        : mod.id === 'history-intel'
        ? historyCount
        : null;

    return (
      <button
        key={mod.id}
        type="button"
        onClick={() => onSelectModule(mod.id)}
        className={`group flex w-full items-center justify-between gap-2.5 rounded-xl border px-3 py-2.5 text-left transition-all cursor-pointer ${
          active
            ? 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-text)] shadow-sm'
            : 'border-transparent bg-transparent text-[var(--hx-muted)] hover:border-[var(--hx-border)] hover:bg-[var(--hx-surface-2)] hover:text-[var(--hx-text)]'
        }`}
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border transition-colors ${
              active
                ? 'border-[var(--hx-border-strong)] bg-[var(--hx-surface)] text-[var(--hx-accent)]'
                : 'border-[var(--hx-border)] bg-[var(--hx-surface-inset)] text-[var(--hx-muted)] group-hover:text-[var(--hx-accent)]'
            }`}
          >
            {mod.icon}
          </span>
          <div className="min-w-0">
            <div className="truncate text-xs font-bold tracking-tight">{mod.title}</div>
            <div className="truncate text-[10.5px] text-[var(--hx-subtle)]">{mod.subtitle}</div>
          </div>
        </div>

        {badge !== null && (
          <span className="shrink-0 rounded-md border border-[var(--hx-border)] bg-[var(--hx-surface-inset)] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--hx-accent)] tabular-nums">
            {badge}
          </span>
        )}
      </button>
    );
  };

  return (
    <aside className="hx-card rounded-2xl p-3 lg:sticky lg:top-[76px]">
      <div className="mb-2 px-1.5 text-[10px] font-bold uppercase tracking-widest text-[var(--hx-subtle)]">
        Inspection Modules
      </div>
      <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-1">
        {MODULES.filter((m) => m.group === 'inspect').map(renderButton)}
      </div>

      <div className="my-3 border-t border-[var(--hx-border)]" />

      <div className="mb-2 px-1.5 text-[10px] font-bold uppercase tracking-widest text-[var(--hx-subtle)]">
        Governance &amp; Telemetry
      </div>
      <div className="grid grid-cols-2 gap-1.5 lg:grid-cols-1">
        {MODULES.filter((m) => m.group === 'manage').map(renderButton)}
      </div>
    </aside>
  );
};
