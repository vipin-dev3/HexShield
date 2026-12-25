import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ClipboardCopy,
  Download,
  History,
  Plus,
  Puzzle,
  Radio,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  AllowlistRule,
  AllowlistRuleType,
  CustomDetectionRule,
  CustomRuleType,
  EngineWeightProfile,
  ScanHistoryEntry,
  ThreatIntelConfig,
  ThreatVerdict,
} from '../types/threat';
import {
  exportHistoryToCsv,
  exportHistoryToJson,
  exportRulepackJson,
  formatDateTimeCompact,
} from '../utils/exportUtils';
import { DEFAULT_WEIGHT_PROFILE } from '../engine/spamAnalyzer';

export type BottomConsoleTab = 'history' | 'allowlist' | 'rules' | 'intel';

interface ScanHistoryAndRulesProps {
  mode: 'policy-studio' | 'history-intel';
  activeTab: BottomConsoleTab;
  onTabChange: (tab: BottomConsoleTab) => void;
  history: ScanHistoryEntry[];
  onInspectHistoryItem: (entry: ScanHistoryEntry) => void;
  onClearHistory: () => void;
  allowlist: AllowlistRule[];
  onAddAllowlistRule: (type: AllowlistRuleType, value: string, note?: string) => void;
  onToggleAllowlistRule: (id: string) => void;
  onDeleteAllowlistRule: (id: string) => void;
  customRules: CustomDetectionRule[];
  onAddCustomRule: (
    name: string,
    type: CustomRuleType,
    pattern: string,
    weight: number,
    severity: CustomDetectionRule['severity']
  ) => void;
  onToggleCustomRule: (id: string) => void;
  onDeleteCustomRule: (id: string) => void;
  weightProfile: EngineWeightProfile;
  onWeightProfileChange: (profile: EngineWeightProfile) => void;
  onImportRulepack: (
    allowlist: AllowlistRule[],
    customRules: CustomDetectionRule[],
    weights?: EngineWeightProfile
  ) => void;
  customTrainedCount: number;
  onResetCalibration: () => void;
  intelConfig: ThreatIntelConfig;
  onIntelConfigChange: (config: ThreatIntelConfig) => void;
}

function verdictBadgeClass(verdict: ThreatVerdict): string {
  switch (verdict) {
    case 'CRITICAL PHISHING':
      return 'border-[#f43f5e]/45 bg-[#f43f5e]/15 text-[#f43f5e]';
    case 'SPAM':
      return 'border-[#f43f5e]/35 bg-[#f43f5e]/10 text-[#e11d48]';
    case 'SUSPICIOUS':
      return 'border-[#f59e0b]/40 bg-[#f59e0b]/15 text-[#d97706]';
    case 'CLEAN':
      return 'border-[#10b981]/35 bg-[#10b981]/12 text-[#10b981]';
  }
}

export const ScanHistoryAndRules: React.FC<ScanHistoryAndRulesProps> = ({
  mode,
  activeTab,
  onTabChange,
  history,
  onInspectHistoryItem,
  onClearHistory,
  allowlist,
  onAddAllowlistRule,
  onToggleAllowlistRule,
  onDeleteAllowlistRule,
  customRules,
  onAddCustomRule,
  onToggleCustomRule,
  onDeleteCustomRule,
  weightProfile,
  onWeightProfileChange,
  onImportRulepack,
  customTrainedCount,
  onResetCalibration,
  intelConfig,
  onIntelConfigChange,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | ThreatVerdict>('ALL');

  const [newRuleType, setNewRuleType] = useState<AllowlistRuleType>('domain');
  const [newRuleValue, setNewRuleValue] = useState('');
  const [newRuleNote, setNewRuleNote] = useState('');

  const [customName, setCustomName] = useState('');
  const [customType, setCustomType] = useState<CustomRuleType>('keyword');
  const [customPattern, setCustomPattern] = useState('');
  const [customWeight, setCustomWeight] = useState(20);
  const [customSeverity, setCustomSeverity] = useState<CustomDetectionRule['severity']>('high');
  const [ruleImportError, setRuleImportError] = useState('');
  const rulepackFileRef = useRef<HTMLInputElement | null>(null);

  const [copiedBookmarklet, setCopiedBookmarklet] = useState(false);

  const filteredHistory = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((item) => {
      if (verdictFilter !== 'ALL' && item.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        item.rawText.toLowerCase().includes(q) ||
        (item.sender?.toLowerCase().includes(q) ?? false) ||
        (item.subject?.toLowerCase().includes(q) ?? false) ||
        item.topReason.toLowerCase().includes(q)
      );
    });
  }, [history, searchQuery, verdictFilter]);

  const handleCreateAllowlist = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newRuleValue.trim();
    if (!cleaned) return;
    onAddAllowlistRule(newRuleType, cleaned, newRuleNote.trim() || undefined);
    setNewRuleValue('');
    setNewRuleNote('');
  };

  const handleCreateCustomRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customName.trim() || !customPattern.trim()) return;
    onAddCustomRule(
      customName.trim(),
      customType,
      customPattern.trim(),
      customWeight,
      customSeverity
    );
    setCustomName('');
    setCustomPattern('');
  };

  const handleRulepackUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result ?? '')) as {
          allowlist?: AllowlistRule[];
          customRules?: CustomDetectionRule[];
          weightProfile?: EngineWeightProfile;
        };
        onImportRulepack(
          Array.isArray(parsed.allowlist) ? parsed.allowlist : [],
          Array.isArray(parsed.customRules) ? parsed.customRules : [],
          parsed.weightProfile
        );
        setRuleImportError('');
      } catch {
        setRuleImportError('Invalid JSON rulepack format.');
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const bookmarkletCode = useMemo(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5173';
    return `javascript:(()=>{const s=window.getSelection()?.toString().trim()||location.href;const c=/^https?:\\/\\//i.test(s)?'url':'sms';window.open('${origin}/?channel='+c+'&payload='+encodeURIComponent(s),'_blank');})();`;
  }, []);

  const handleCopyBookmarklet = async () => {
    try {
      await navigator.clipboard.writeText(bookmarkletCode);
      setCopiedBookmarklet(true);
      window.setTimeout(() => setCopiedBookmarklet(false), 2000);
    } catch {
      // ignore
    }
  };

  const effectiveTab: BottomConsoleTab =
    mode === 'policy-studio'
      ? activeTab === 'rules'
        ? 'rules'
        : 'allowlist'
      : activeTab === 'intel'
      ? 'intel'
      : 'history';

  return (
    <section className="hx-card min-w-0 rounded-2xl overflow-hidden">
      {/* Header Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[var(--hx-border)] px-4 py-3 sm:px-5 sm:py-3.5">
        <div className="hx-scroll-x flex items-center gap-2 pb-0.5">
          {mode === 'history-intel' ? (
            <>
              <button
                type="button"
                onClick={() => onTabChange('history')}
                className={`inline-flex min-h-[44px] sm:min-h-[34px] shrink-0 items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
                  effectiveTab === 'history'
                    ? 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                    : 'border-transparent text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                }`}
              >
                <History className="h-3.5 w-3.5" />
                <span>Recent Scans</span>
                <span className="hx-inset rounded px-1.5 py-0.5 font-mono text-[10px] text-[var(--hx-mono)] tabular-nums">
                  {history.length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => onTabChange('intel')}
                className={`inline-flex min-h-[44px] sm:min-h-[34px] shrink-0 items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
                  effectiveTab === 'intel'
                    ? 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                    : 'border-transparent text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                }`}
              >
                <Radio className="h-3.5 w-3.5" />
                <span>Threat Intel &amp; Companion</span>
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => onTabChange('allowlist')}
                className={`inline-flex min-h-[44px] sm:min-h-[34px] shrink-0 items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
                  effectiveTab === 'allowlist'
                    ? 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                    : 'border-transparent text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                }`}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Trusted Allowlist</span>
                <span className="hx-inset rounded px-1.5 py-0.5 font-mono text-[10px] text-[var(--hx-mono)] tabular-nums">
                  {allowlist.filter((r) => r.enabled).length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => onTabChange('rules')}
                className={`inline-flex min-h-[44px] sm:min-h-[34px] shrink-0 items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
                  effectiveTab === 'rules'
                    ? 'border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                    : 'border-transparent text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                }`}
              >
                <Sliders className="h-3.5 w-3.5" />
                <span>Custom Rules &amp; Weights</span>
                <span className="hx-inset rounded px-1.5 py-0.5 font-mono text-[10px] text-[var(--hx-mono)] tabular-nums">
                  {customRules.filter((r) => r.enabled).length}
                </span>
              </button>
            </>
          )}
        </div>

        {effectiveTab === 'history' && history.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => exportHistoryToJson(filteredHistory)}
              className="hx-panel inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
            >
              <Download className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={() => exportHistoryToCsv(filteredHistory)}
              className="hx-panel inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
            >
              <Download className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              onClick={onClearHistory}
              className="inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 rounded-lg border border-[#f43f5e]/30 bg-[#f43f5e]/10 px-2.5 py-1 text-xs sm:text-[11px] font-semibold text-[#e11d48] hover:bg-[#f43f5e]/20 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
              <span>Clear</span>
            </button>
          </div>
        )}
      </div>

      {/* TAB 1: Recent Scans */}
      {effectiveTab === 'history' && (
        <div className="p-4 sm:p-5">
          <div className="mb-4 flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1 sm:max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 sm:h-3.5 sm:w-3.5 -translate-y-1/2 text-[var(--hx-subtle)]" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search scan text, sender, or signal reason..."
                className="hx-inset min-h-[44px] sm:min-h-[36px] w-full rounded-xl py-2 pl-9 pr-3 text-base sm:text-xs text-[var(--hx-text)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
              />
            </div>

            <div className="hx-scroll-x flex sm:flex-wrap items-center gap-1.5 pb-1">
              {(['ALL', 'CRITICAL PHISHING', 'SPAM', 'SUSPICIOUS', 'CLEAN'] as const).map((v) => (
                <button
                  key={v}
                  type="button"
                  onClick={() => setVerdictFilter(v)}
                  className={`min-h-[44px] sm:min-h-[30px] shrink-0 rounded-lg border px-2.5 py-1 font-mono text-[11px] sm:text-[10px] font-semibold transition-colors cursor-pointer ${
                    verdictFilter === v
                      ? 'border-[var(--hx-accent)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                      : 'border-[var(--hx-border)] bg-[var(--hx-surface-inset)] text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                  }`}
                >
                  {v}
                </button>
              ))}
            </div>
          </div>

          {filteredHistory.length === 0 ? (
            <div className="hx-inset rounded-xl border-dashed py-12 text-center">
              <p className="text-xs text-[var(--hx-muted)]">
                {history.length === 0
                  ? 'No scans logged yet. Run a check in any inspection module to populate history.'
                  : 'No recorded scans match your search or verdict filter.'}
              </p>
            </div>
          ) : (
            <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
              {filteredHistory.map((entry) => (
                <div
                  key={entry.id}
                  className="hx-inset flex flex-col justify-between gap-2.5 rounded-xl px-4 py-3 transition-colors hover:border-[var(--hx-border-strong)] sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-[var(--hx-subtle)] tabular-nums">
                        {formatDateTimeCompact(entry.timestamp)}
                      </span>
                      <span className="hx-panel rounded px-1.5 py-0.5 font-mono text-[10px] uppercase text-[var(--hx-accent)]">
                        {entry.channel}
                      </span>
                      {entry.allowlistMatched && (
                        <span className="inline-flex items-center gap-1 rounded border border-[#10b981]/35 bg-[#10b981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#10b981]">
                          <CheckCircle2 className="h-2.5 w-2.5" />
                          Allowlist Matched
                        </span>
                      )}
                      {entry.sender && (
                        <span className="font-mono text-[11px] text-[var(--hx-muted)] truncate max-w-[200px]">
                          {entry.sender}
                        </span>
                      )}
                    </div>
                    <p className="truncate font-mono text-xs text-[var(--hx-mono)]">{entry.preview}</p>
                    <p className="truncate text-[11px] text-[var(--hx-muted)]">{entry.topReason}</p>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center justify-between sm:justify-end gap-2.5 pt-1 sm:pt-0">
                    <div className="flex items-center gap-2.5">
                      <div className="text-left sm:text-right font-mono tabular-nums">
                        <div className="text-xs font-bold text-[var(--hx-text)]">
                          {entry.riskScore}/100
                        </div>
                        <div className="text-[10px] text-[var(--hx-subtle)]">
                          {entry.confidence}% conf
                        </div>
                      </div>
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${verdictBadgeClass(
                          entry.verdict
                        )}`}
                      >
                        {entry.verdict}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => onInspectHistoryItem(entry)}
                      className="hx-panel min-h-[44px] sm:min-h-[30px] rounded-lg px-3 py-1 text-xs sm:text-[11px] font-semibold text-[var(--hx-accent)] hover:border-[var(--hx-accent)] cursor-pointer"
                    >
                      Inspect
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Allowlist */}
      {effectiveTab === 'allowlist' && (
        <div className="grid gap-5 p-4 sm:p-5 lg:grid-cols-12">
          <div className="lg:col-span-5 space-y-4">
            <form onSubmit={handleCreateAllowlist} className="hx-inset rounded-xl p-4 space-y-3">
              <div>
                <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                  Add Trusted Allowlist Rule
                </h3>
                <p className="mt-0.5 text-[11px] text-[var(--hx-muted)]">
                  Trusted domains, senders, or keywords reduce false-positive scores and trigger an
                  Allowlist Matched badge.
                </p>
              </div>

              <div className="hx-card grid grid-cols-3 gap-1.5 rounded-lg p-1">
                {(['domain', 'sender', 'keyword'] as AllowlistRuleType[]).map((type) => (
                  <button
                    key={type}
                    type="button"
                    onClick={() => setNewRuleType(type)}
                    className={`min-h-[44px] sm:min-h-[32px] rounded-md py-1.5 font-mono text-[11px] font-semibold uppercase transition-colors cursor-pointer ${
                      newRuleType === type
                        ? 'bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                        : 'text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                    }`}
                  >
                    {type}
                  </button>
                ))}
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[var(--hx-muted)]">
                  {newRuleType === 'domain'
                    ? 'Trusted Domain'
                    : newRuleType === 'sender'
                    ? 'Trusted Sender ID / Email'
                    : 'Trusted Keyword / Phrase'}
                </label>
                <input
                  type="text"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  value={newRuleValue}
                  onChange={(e) => setNewRuleValue(e.target.value)}
                  placeholder={
                    newRuleType === 'domain'
                      ? 'e.g. github.com or northwind.example'
                      : newRuleType === 'sender'
                      ? 'e.g. NORTHWIND or noreply@github.com'
                      : 'e.g. sprint planning notes'
                  }
                  className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-3 py-2 font-mono text-base sm:text-xs text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[var(--hx-muted)]">
                  Note (Optional)
                </label>
                <input
                  type="text"
                  value={newRuleNote}
                  onChange={(e) => setNewRuleNote(e.target.value)}
                  placeholder="e.g. Official corporate vendor notifications"
                  className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-3 py-2 text-base sm:text-xs text-[var(--hx-text)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={!newRuleValue.trim()}
                className="inline-flex min-h-[44px] w-full items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-bold uppercase tracking-wider disabled:opacity-45 cursor-pointer"
                style={{
                  backgroundColor: 'var(--hx-accent)',
                  color: 'var(--hx-accent-contrast)',
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Add Allowlist Rule</span>
              </button>
            </form>

            <div className="hx-inset flex items-center justify-between gap-3 rounded-xl px-4 py-3">
              <div>
                <p className="text-xs font-semibold text-[var(--hx-text)]">
                  Naive Bayes Custom Calibration
                </p>
                <p className="font-mono text-[11px] text-[var(--hx-muted)] tabular-nums">
                  {customTrainedCount} user-labeled sample{customTrainedCount === 1 ? '' : 's'} active
                </p>
              </div>
              <button
                type="button"
                onClick={onResetCalibration}
                disabled={customTrainedCount === 0}
                className="hx-panel inline-flex min-h-[44px] sm:min-h-[32px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] disabled:opacity-40 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                <span>Reset</span>
              </button>
            </div>
          </div>

          <div className="lg:col-span-7">
            <div className="mb-2.5 flex items-center justify-between">
              <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                Configured Allowlist Policies ({allowlist.length})
              </h3>
              <span className="font-mono text-[11px] text-[var(--hx-muted)]">
                Persisted in localStorage
              </span>
            </div>

            {allowlist.length === 0 ? (
              <div className="hx-inset rounded-xl border-dashed py-10 text-center">
                <p className="text-xs text-[var(--hx-muted)]">No allowlist rules configured.</p>
              </div>
            ) : (
              <div className="max-h-[360px] space-y-2 overflow-y-auto pr-1">
                {allowlist.map((rule) => (
                  <div
                    key={rule.id}
                    className={`hx-inset flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 rounded-xl px-3.5 py-2.5 transition-colors ${
                      rule.enabled ? '' : 'opacity-55'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[var(--hx-accent)]">
                          {rule.type}
                        </span>
                        <span className="truncate font-mono text-xs font-semibold text-[var(--hx-text)]">
                          {rule.value}
                        </span>
                      </div>
                      {rule.note && (
                        <p className="mt-0.5 truncate text-[11px] text-[var(--hx-muted)]">{rule.note}</p>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => onToggleAllowlistRule(rule.id)}
                        className={`min-h-[44px] sm:min-h-[30px] rounded-lg border px-3 py-1 font-mono text-[11px] sm:text-[10px] font-semibold cursor-pointer ${
                          rule.enabled
                            ? 'border-[#10b981]/40 bg-[#10b981]/15 text-[#10b981]'
                            : 'border-[var(--hx-border)] bg-[var(--hx-surface)] text-[var(--hx-muted)]'
                        }`}
                      >
                        {rule.enabled ? 'ACTIVE' : 'PAUSED'}
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteAllowlistRule(rule.id)}
                        aria-label={`Delete allowlist rule ${rule.value}`}
                        className="hx-panel flex min-h-[44px] min-w-[44px] sm:min-h-[30px] sm:min-w-[30px] items-center justify-center rounded-lg p-1.5 text-[var(--hx-muted)] hover:border-[#f43f5e] hover:text-[#f43f5e] cursor-pointer"
                      >
                        <Trash2 className="h-4 w-4 sm:h-3.5 sm:w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: Custom Detection Rules & Weight Tuning Studio */}
      {effectiveTab === 'rules' && (
        <div className="grid gap-5 p-4 sm:p-5 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <form onSubmit={handleCreateCustomRule} className="hx-inset rounded-xl p-4 space-y-3">
              <div>
                <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                  Create Custom Detection Rule
                </h3>
                <p className="mt-0.5 text-[11px] text-[var(--hx-muted)]">
                  Author organization-specific blocklist domains, keywords, or regex patterns with
                  custom risk weights.
                </p>
              </div>

              <input
                type="text"
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                placeholder="Rule name (e.g. Executive Wire Lure)"
                className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-3 py-2 text-base sm:text-xs text-[var(--hx-text)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
              />

              <div className="hx-card grid grid-cols-3 gap-1.5 rounded-lg p-1">
                {(['keyword', 'regex', 'domain'] as CustomRuleType[]).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setCustomType(t)}
                    className={`min-h-[44px] sm:min-h-[32px] rounded-md py-1.5 font-mono text-[11px] font-semibold uppercase transition-colors cursor-pointer ${
                      customType === t
                        ? 'bg-[#f43f5e]/20 text-[#f43f5e]'
                        : 'text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>

              <input
                type="text"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                value={customPattern}
                onChange={(e) => setCustomPattern(e.target.value)}
                placeholder={
                  customType === 'regex'
                    ? 'Regex pattern (e.g. \\bkindly\\s+send\\s+gift\\s*card\\b)'
                    : customType === 'domain'
                    ? 'Blocked domain (e.g. evil-corp-login.xyz)'
                    : 'Keyword phrase (e.g. CEO urgent request)'
                }
                className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-3 py-2 font-mono text-base sm:text-xs text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
              />

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 flex justify-between text-[11px] text-[var(--hx-muted)] font-mono tabular-nums">
                    <span>Risk Weight</span>
                    <span className="text-[#f43f5e]">+{customWeight} pts</span>
                  </label>
                  <input
                    type="range"
                    min={5}
                    max={50}
                    step={5}
                    value={customWeight}
                    onChange={(e) => setCustomWeight(Number(e.target.value))}
                    className="h-8 w-full accent-[#f43f5e] cursor-pointer"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-[var(--hx-muted)]">Severity</label>
                  <select
                    value={customSeverity}
                    onChange={(e) =>
                      setCustomSeverity(e.target.value as CustomDetectionRule['severity'])
                    }
                    className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-2.5 py-1.5 font-mono text-base sm:text-xs text-[var(--hx-text)]"
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select>
                </div>
              </div>

              <button
                type="submit"
                disabled={!customName.trim() || !customPattern.trim()}
                className="inline-flex min-h-[44px] w-full items-center justify-center gap-1.5 rounded-lg border border-[#f43f5e]/50 bg-[#f43f5e] px-3.5 py-2 text-xs font-bold uppercase tracking-wider text-white hover:bg-[#fb7185] disabled:opacity-45 cursor-pointer"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                <span>Add Detection Rule</span>
              </button>
            </form>
          </div>

          <div className="lg:col-span-7 space-y-4">
            <div className="hx-inset rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                  Category Weight Tuning
                </h3>
                <div className="flex flex-wrap items-center gap-1.5">
                  <input
                    ref={rulepackFileRef}
                    type="file"
                    accept=".json"
                    onChange={handleRulepackUpload}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => rulepackFileRef.current?.click()}
                    className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
                  >
                    <Upload className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
                    <span>Import Rulepack</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => exportRulepackJson(allowlist, customRules, weightProfile)}
                    className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs sm:text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5 sm:h-3 sm:w-3 text-[var(--hx-accent)]" />
                    <span>Export Rulepack</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onWeightProfileChange(DEFAULT_WEIGHT_PROFILE)}
                    className="hx-panel min-h-[44px] sm:min-h-[30px] rounded-lg px-2.5 py-1 text-xs sm:text-[11px] font-semibold text-[var(--hx-muted)] hover:text-[var(--hx-text)] cursor-pointer"
                  >
                    Reset
                  </button>
                </div>
              </div>

              {ruleImportError && <p className="text-[11px] text-[#f43f5e]">{ruleImportError}</p>}

              <div className="grid gap-3 sm:grid-cols-2">
                {(
                  [
                    { key: 'urgencySocial', label: 'Urgency & Social Engineering' },
                    { key: 'linkDomain', label: 'Link & Domain Anomalies' },
                    { key: 'formattingPayload', label: 'Formatting & Payload' },
                    { key: 'naiveBayes', label: 'Naive Bayes Classifier' },
                  ] as { key: keyof EngineWeightProfile; label: string }[]
                ).map((item) => (
                  <div key={item.key} className="hx-card rounded-lg p-2.5">
                    <div className="mb-1 flex items-center justify-between text-[11px] font-mono tabular-nums">
                      <span className="text-[var(--hx-text-soft)]">{item.label}</span>
                      <span className="text-[var(--hx-accent)] font-bold">
                        {weightProfile[item.key].toFixed(1)}x
                      </span>
                    </div>
                    <input
                      type="range"
                      min={0.5}
                      max={2}
                      step={0.1}
                      value={weightProfile[item.key]}
                      onChange={(e) =>
                        onWeightProfileChange({
                          ...weightProfile,
                          [item.key]: Number(e.target.value),
                        })
                      }
                      className="w-full accent-[var(--hx-accent)]"
                    />
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                Active Custom Detection Rules ({customRules.length})
              </h3>
              {customRules.length === 0 ? (
                <div className="hx-inset rounded-xl border-dashed py-6 text-center">
                  <p className="text-xs text-[var(--hx-muted)]">
                    No custom detection rules yet. Create one on the left or import a team rulepack.
                  </p>
                </div>
              ) : (
                <div className="max-h-[220px] space-y-2 overflow-y-auto pr-1">
                  {customRules.map((rule) => (
                    <div
                      key={rule.id}
                      className={`hx-inset flex items-center justify-between gap-3 rounded-xl px-3.5 py-2 ${
                        rule.enabled ? '' : 'opacity-55'
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold text-[var(--hx-text)]">
                            {rule.name}
                          </span>
                          <span className="rounded border border-[#f43f5e]/30 bg-[#f43f5e]/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#e11d48]">
                            {rule.type}
                          </span>
                          <span className="font-mono text-[11px] font-bold text-[#f43f5e] tabular-nums">
                            +{rule.weight}
                          </span>
                        </div>
                        <p className="truncate font-mono text-[11px] text-[var(--hx-muted)]">
                          {rule.pattern}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => onToggleCustomRule(rule.id)}
                          className={`min-h-[44px] sm:min-h-[30px] rounded-lg border px-3 py-1 font-mono text-[11px] sm:text-[10px] font-semibold cursor-pointer ${
                            rule.enabled
                              ? 'border-[#10b981]/40 bg-[#10b981]/15 text-[#10b981]'
                              : 'border-[var(--hx-border)] bg-[var(--hx-surface)] text-[var(--hx-muted)]'
                          }`}
                        >
                          {rule.enabled ? 'ON' : 'OFF'}
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteCustomRule(rule.id)}
                          aria-label={`Delete custom rule ${rule.name}`}
                          className="hx-panel flex min-h-[44px] min-w-[44px] sm:min-h-[30px] sm:min-w-[30px] items-center justify-center rounded-lg p-1.5 text-[var(--hx-muted)] hover:border-[#f43f5e] hover:text-[#f43f5e] cursor-pointer"
                        >
                          <Trash2 className="h-4 w-4 sm:h-3.5 sm:w-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Threat Intel Connectors & Companion Extension */}
      {effectiveTab === 'intel' && (
        <div className="grid gap-5 p-4 sm:p-5 lg:grid-cols-12">
          <div className="hx-inset lg:col-span-7 rounded-xl p-4 space-y-3.5">
            <div>
              <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                Live Threat-Intel Enrichment Connectors
              </h3>
              <p className="mt-0.5 text-[11px] text-[var(--hx-muted)]">
                Triggered on demand when clicking <strong>Live Intel</strong> or pasting links with
                auto-verify enabled. Keys stay strictly in browser localStorage.
              </p>
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2">
              <label className="hx-card flex min-h-[44px] items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs text-[var(--hx-text)] cursor-pointer">
                <span>RDAP Domain Age (rdap.org)</span>
                <input
                  type="checkbox"
                  checked={intelConfig.enableRdap}
                  onChange={(e) =>
                    onIntelConfigChange({ ...intelConfig, enableRdap: e.target.checked })
                  }
                  className="h-5 w-5 accent-[var(--hx-accent)] cursor-pointer"
                />
              </label>

              <label className="hx-card flex min-h-[44px] items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs text-[var(--hx-text)] cursor-pointer">
                <span>DNS-over-HTTPS (dns.google)</span>
                <input
                  type="checkbox"
                  checked={intelConfig.enableDoh}
                  onChange={(e) =>
                    onIntelConfigChange({ ...intelConfig, enableDoh: e.target.checked })
                  }
                  className="h-5 w-5 accent-[var(--hx-accent)] cursor-pointer"
                />
              </label>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[var(--hx-muted)]">
                  Google Safe Browsing Key
                </label>
                <input
                  type="password"
                  autoComplete="off"
                  value={intelConfig.safeBrowsingApiKey}
                  onChange={(e) =>
                    onIntelConfigChange({ ...intelConfig, safeBrowsingApiKey: e.target.value })
                  }
                  placeholder="Optional BYO key"
                  className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-2.5 py-1.5 font-mono text-base sm:text-xs text-[var(--hx-mono)] placeholder-[var(--hx-subtle)]"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[var(--hx-muted)]">
                  VirusTotal API Key
                </label>
                <input
                  type="password"
                  autoComplete="off"
                  value={intelConfig.virusTotalApiKey}
                  onChange={(e) =>
                    onIntelConfigChange({ ...intelConfig, virusTotalApiKey: e.target.value })
                  }
                  placeholder="Optional BYO key"
                  className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-2.5 py-1.5 font-mono text-base sm:text-xs text-[var(--hx-mono)] placeholder-[var(--hx-subtle)]"
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-[var(--hx-muted)]">
                  URLhaus Auth Key
                </label>
                <input
                  type="password"
                  autoComplete="off"
                  value={intelConfig.urlhausAuthKey}
                  onChange={(e) =>
                    onIntelConfigChange({ ...intelConfig, urlhausAuthKey: e.target.value })
                  }
                  placeholder="Optional BYO key"
                  className="hx-card min-h-[44px] sm:min-h-[36px] w-full rounded-lg px-2.5 py-1.5 font-mono text-base sm:text-xs text-[var(--hx-mono)] placeholder-[var(--hx-subtle)]"
                />
              </div>
            </div>
          </div>

          <div className="hx-inset lg:col-span-5 rounded-xl p-4 space-y-3">
            <div className="flex items-center gap-2">
              <Puzzle className="h-4 w-4 text-[var(--hx-accent)]" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--hx-text)]">
                Browser Companion &amp; Bookmarklet
              </h3>
            </div>
            <p className="text-[11px] leading-relaxed text-[var(--hx-muted)]">
              HexShield supports URL deep-links (<code className="text-[var(--hx-text)]">?channel=...&amp;payload=...</code>).
              A ready-to-load Manifest V3 Chrome/Edge extension is included in{' '}
              <code className="text-[var(--hx-accent)]">extension/</code>, or copy this instant
              bookmarklet:
            </p>

            <div className="hx-card rounded-lg p-2.5 font-mono text-[10px] text-[var(--hx-muted)] break-all max-h-20 overflow-y-auto">
              {bookmarkletCode}
            </div>

            <button
              type="button"
              onClick={handleCopyBookmarklet}
              className="inline-flex min-h-[44px] w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] px-3 py-2 text-xs font-semibold text-[var(--hx-accent)] cursor-pointer"
            >
              {copiedBookmarklet ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#10b981]" />
                  <span className="text-[#10b981]">Bookmarklet Copied!</span>
                </>
              ) : (
                <>
                  <ClipboardCopy className="h-3.5 w-3.5" />
                  <span>Copy Selection Inspector Bookmarklet</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}
    </section>
  );
};
