import React, { useMemo, useRef } from 'react';
import {
  Download,
  FileSpreadsheet,
  Layers,
  Play,
  Upload,
} from 'lucide-react';
import { BatchScanItem, ThreatVerdict } from '../../types/threat';
import { exportBatchToCsv, exportBatchToJson } from '../../utils/exportUtils';

export type BatchVerdictFilter = 'ALL' | 'HIGH_RISK' | 'SUSPICIOUS' | 'CLEAN';

interface BatchTriageModuleProps {
  batchText: string;
  onBatchTextChange: (val: string) => void;
  onLoadBatchSample: () => void;
  onRunBatch: () => void;
  batchResults: BatchScanItem[];
  batchFilter: BatchVerdictFilter;
  onBatchFilterChange: (filter: BatchVerdictFilter) => void;
  selectedBatchIndex: number | null;
  onSelectBatchItem: (item: BatchScanItem) => void;
}

function verdictPillStyle(verdict: ThreatVerdict): string {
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

export const BatchTriageModule: React.FC<BatchTriageModuleProps> = ({
  batchText,
  onBatchTextChange,
  onLoadBatchSample,
  onRunBatch,
  batchResults,
  batchFilter,
  onBatchFilterChange,
  selectedBatchIndex,
  onSelectBatchItem,
}) => {
  const batchFileRef = useRef<HTMLInputElement | null>(null);

  const batchLineCount = useMemo(
    () =>
      batchText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean).length,
    [batchText]
  );

  const filteredBatchResults = useMemo(() => {
    return batchResults.filter((item) => {
      const v = item.result.verdict;
      if (batchFilter === 'HIGH_RISK') return v === 'SPAM' || v === 'CRITICAL PHISHING';
      if (batchFilter === 'SUSPICIOUS') return v === 'SUSPICIOUS';
      if (batchFilter === 'CLEAN') return v === 'CLEAN';
      return true;
    });
  }, [batchResults, batchFilter]);

  const batchCounts = useMemo(() => {
    let highRisk = 0;
    let suspicious = 0;
    let clean = 0;
    for (const item of batchResults) {
      if (item.result.verdict === 'SPAM' || item.result.verdict === 'CRITICAL PHISHING') highRisk += 1;
      else if (item.result.verdict === 'SUSPICIOUS') suspicious += 1;
      else clean += 1;
    }
    return { all: batchResults.length, highRisk, suspicious, clean };
  }, [batchResults]);

  const handleBatchFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const raw = typeof reader.result === 'string' ? reader.result : '';
      if (!raw) return;
      if (file.name.toLowerCase().endsWith('.csv')) {
        const lines = raw
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        const parsed = lines
          .filter((line, idx) => !(idx === 0 && /^(text|message|payload|url|content|body)\b/i.test(line)))
          .map((line) => {
            const match = line.match(/^"((?:[^"]|"")*)"(?:,.*)?$/);
            if (match) return match[1].replace(/""/g, '"');
            const commaIdx = line.indexOf(',');
            if (commaIdx > 0 && !line.startsWith('http')) {
              const first = line.slice(0, commaIdx).trim();
              const rest = line.slice(commaIdx + 1).trim();
              return rest.length > first.length ? rest : first;
            }
            return line;
          });
        onBatchTextChange(parsed.join('\n'));
      } else {
        onBatchTextChange(raw);
      }
    };
    reader.readAsText(file);
    event.target.value = '';
  };

  return (
    <section className="hx-card min-w-0 flex flex-col rounded-2xl overflow-hidden">
      <div className="border-b border-[var(--hx-border)] px-4 py-3.5 sm:px-5 sm:py-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--hx-border-strong)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]">
              <Layers className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <h2 className="hx-fluid-heading font-bold text-[var(--hx-text)]">
                Batch Triage Center
              </h2>
              <p className="text-xs text-[var(--hx-muted)]">
                Classify multi-line message logs or .txt / .csv exports in one pass
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <input
              ref={batchFileRef}
              type="file"
              accept=".txt,.csv"
              onChange={handleBatchFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => batchFileRef.current?.click()}
              className="hx-panel inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
            >
              <Upload className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
              <span>Upload .txt / .csv</span>
            </button>
            <button
              type="button"
              onClick={onLoadBatchSample}
              className="hx-panel inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
            >
              <FileSpreadsheet className="h-3.5 w-3.5 text-[var(--hx-accent)]" />
              <span>Load Sample</span>
            </button>
          </div>
        </div>
      </div>

      <div className="flex flex-col gap-3.5 p-4 sm:p-5">
        <textarea
          rows={6}
          value={batchText}
          onChange={(e) => onBatchTextChange(e.target.value)}
          spellCheck={false}
          placeholder="Paste one SMS, email snippet, or URL per line to triage in bulk..."
          className="hx-inset w-full resize-y rounded-xl p-3 font-mono text-base sm:text-xs leading-relaxed text-[var(--hx-mono)] placeholder-[var(--hx-subtle)] focus:border-[var(--hx-accent)] focus:outline-none"
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-xs text-[var(--hx-muted)] tabular-nums">
            {batchLineCount} queued line{batchLineCount === 1 ? '' : 's'}
          </span>
          <button
            type="button"
            onClick={onRunBatch}
            disabled={batchLineCount === 0}
            className="inline-flex min-h-[44px] flex-1 sm:flex-initial items-center justify-center gap-2 rounded-xl px-4 py-2 text-xs font-bold uppercase tracking-wider transition-opacity disabled:opacity-45 cursor-pointer"
            style={{
              backgroundColor: 'var(--hx-accent)',
              color: 'var(--hx-accent-contrast)',
            }}
          >
            <Play className="h-3.5 w-3.5 fill-current" />
            <span>Run Batch Triage</span>
          </button>
        </div>

        {batchResults.length > 0 && (
          <div className="mt-1 flex flex-col gap-2.5 border-t border-[var(--hx-border)] pt-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="hx-scroll-x flex sm:flex-wrap items-center gap-1.5 pb-1">
                {(
                  [
                    { key: 'ALL', label: `All (${batchCounts.all})` },
                    { key: 'HIGH_RISK', label: `High Risk (${batchCounts.highRisk})` },
                    { key: 'SUSPICIOUS', label: `Suspicious (${batchCounts.suspicious})` },
                    { key: 'CLEAN', label: `Clean (${batchCounts.clean})` },
                  ] as { key: BatchVerdictFilter; label: string }[]
                ).map((f) => (
                  <button
                    key={f.key}
                    type="button"
                    onClick={() => onBatchFilterChange(f.key)}
                    className={`min-h-[44px] sm:min-h-[30px] shrink-0 rounded-lg border px-2.5 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer tabular-nums ${
                      batchFilter === f.key
                        ? 'border-[var(--hx-accent)] bg-[var(--hx-accent-soft)] text-[var(--hx-accent)]'
                        : 'border-[var(--hx-border)] bg-[var(--hx-surface-inset)] text-[var(--hx-muted)] hover:text-[var(--hx-text)]'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => exportBatchToJson(filteredBatchResults)}
                  className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
                >
                  <Download className="h-3 w-3 text-[var(--hx-accent)]" />
                  <span>.JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() => exportBatchToCsv(filteredBatchResults)}
                  className="hx-panel inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold text-[var(--hx-text-soft)] hover:text-[var(--hx-text)] cursor-pointer"
                >
                  <Download className="h-3 w-3 text-[var(--hx-accent)]" />
                  <span>.CSV</span>
                </button>
              </div>
            </div>

            <div className="max-h-[320px] space-y-2 overflow-y-auto pr-1">
              {filteredBatchResults.map((item) => {
                const selected = selectedBatchIndex === item.index;
                return (
                  <button
                    key={item.index}
                    type="button"
                    onClick={() => onSelectBatchItem(item)}
                    className={`flex min-h-[52px] w-full flex-col sm:flex-row sm:items-center justify-between gap-2 sm:gap-3 rounded-xl border px-3 py-2.5 text-left transition-all cursor-pointer ${
                      selected
                        ? 'border-[var(--hx-accent)] bg-[var(--hx-accent-soft)]'
                        : 'border-[var(--hx-border)] bg-[var(--hx-surface-inset)] hover:border-[var(--hx-border-strong)]'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-[var(--hx-subtle)] tabular-nums">
                          #{String(item.index + 1).padStart(2, '0')}
                        </span>
                        <span className="hx-panel rounded px-1.5 py-0.5 font-mono text-[10px] uppercase text-[var(--hx-muted)]">
                          {item.result.channel}
                        </span>
                        <p className="truncate font-mono text-xs text-[var(--hx-mono)]">
                          {item.input}
                        </p>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center justify-between sm:justify-end gap-2">
                      <span className="font-mono text-xs font-bold text-[var(--hx-text)] tabular-nums">
                        {item.result.riskScore}/100
                      </span>
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${verdictPillStyle(
                          item.result.verdict
                        )}`}
                      >
                        {item.result.verdict}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
