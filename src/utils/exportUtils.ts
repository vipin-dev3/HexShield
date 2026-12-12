import {
  AllowlistRule,
  BatchScanItem,
  CustomDetectionRule,
  EngineWeightProfile,
  ScanHistoryEntry,
  ThreatAnalysisResult,
} from '../types/threat';

export function formatTimeShort(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '--:--:--';
  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function formatDateTimeCompact(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString([], {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function escapeCsvCell(value: string | number | boolean | undefined): string {
  const str = String(value ?? '');
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportHistoryToJson(entries: ScanHistoryEntry[]): void {
  const payload = JSON.stringify(entries, null, 2);
  triggerDownload(`hexshield-history-${Date.now()}.json`, payload, 'application/json');
}

export function exportHistoryToCsv(entries: ScanHistoryEntry[]): void {
  const headers = [
    'id',
    'timestamp',
    'channel',
    'verdict',
    'riskScore',
    'confidence',
    'urlCount',
    'allowlistMatched',
    'sender',
    'subject',
    'topReason',
    'rawText',
  ];
  const rows = entries.map((e) =>
    [
      e.id,
      e.timestamp,
      e.channel,
      e.verdict,
      e.riskScore,
      e.confidence,
      e.urlCount,
      e.allowlistMatched,
      e.sender ?? '',
      e.subject ?? '',
      e.topReason,
      e.rawText,
    ]
      .map(escapeCsvCell)
      .join(',')
  );
  triggerDownload(`hexshield-history-${Date.now()}.csv`, [headers.join(','), ...rows].join('\n'), 'text/csv');
}

export function exportBatchToJson(items: BatchScanItem[]): void {
  const serialized = items.map((item) => ({
    index: item.index,
    channel: item.result.channel,
    verdict: item.result.verdict,
    riskScore: item.result.riskScore,
    confidence: item.result.confidence,
    summary: item.result.summary,
    urls: item.result.urls.map((u) => u.defanged),
    allowlistMatched: item.result.allowlistMatches.length > 0,
    input: item.input,
  }));
  triggerDownload(`hexshield-batch-${Date.now()}.json`, JSON.stringify(serialized, null, 2), 'application/json');
}

export function exportBatchToCsv(items: BatchScanItem[]): void {
  const headers = [
    'index',
    'channel',
    'verdict',
    'riskScore',
    'confidence',
    'urlsDefanged',
    'allowlistMatched',
    'summary',
    'input',
  ];
  const rows = items.map((item) =>
    [
      item.index,
      item.result.channel,
      item.result.verdict,
      item.result.riskScore,
      item.result.confidence,
      item.result.urls.map((u) => u.defanged).join(' | '),
      item.result.allowlistMatches.length > 0,
      item.result.summary,
      item.input,
    ]
      .map(escapeCsvCell)
      .join(',')
  );
  triggerDownload(`hexshield-batch-${Date.now()}.csv`, [headers.join(','), ...rows].join('\n'), 'text/csv');
}

export function formatIncidentMarkdown(res: ThreatAnalysisResult): string {
  const lines: string[] = [
    `### HexShield Incident Triage Report`,
    `- **Verdict:** \`${res.verdict}\` (**${res.riskScore}/100**, ${res.confidence}% confidence)`,
    `- **Channel:** \`${res.channel.toUpperCase()}\``,
    `- **Timestamp:** \`${res.timestamp}\``,
  ];

  if (res.sender) lines.push(`- **Sender:** \`${res.sender}\``);
  if (res.subject) lines.push(`- **Subject:** ${res.subject}`);
  if (res.emailHeaders?.hasHeaders) {
    lines.push(
      `- **Email Auth:** SPF=\`${res.emailHeaders.spf.toUpperCase()}\`, DKIM=\`${res.emailHeaders.dkim.toUpperCase()}\`, DMARC=\`${res.emailHeaders.dmarc.toUpperCase()}\``
    );
  }

  lines.push('', `**Summary:** ${res.summary}`);

  if (res.urls.length > 0) {
    lines.push('', '**Extracted IOCs (Defanged):**');
    for (const u of res.urls) {
      lines.push(
        `- \`${u.defanged}\` (Domain: \`${u.registrableDomain || 'N/A'}\`, URL Risk: ${u.riskScore}/100${
          u.decodedUnicodeHost ? `, Punycode: \`${u.decodedUnicodeHost}\`` : ''
        })`
      );
    }
  }

  const positiveSignals = res.signals.filter((s) => s.weight > 0);
  if (positiveSignals.length > 0) {
    lines.push('', '**Top Forensic Signals:**');
    for (const sig of positiveSignals.slice(0, 6)) {
      lines.push(`- [+${sig.weight}] **${sig.label}** — ${sig.description}`);
    }
  }

  lines.push('', '**Recommended Actions:**');
  for (const rec of res.recommendations) {
    lines.push(`- ${rec}`);
  }

  return lines.join('\n');
}

export function exportStixBundle(res: ThreatAnalysisResult): void {
  const now = new Date().toISOString();
  const bundleId = `bundle--${crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-1111`}`;
  const objects: Record<string, unknown>[] = [];

  const indicatorIds: string[] = [];

  for (const u of res.urls) {
    const indId = `indicator--${crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${indicatorIds.length}`}`;
    indicatorIds.push(indId);
    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indId,
      created: now,
      modified: now,
      name: `HexShield URL IOC (${res.verdict})`,
      description: `${u.defanged} — ${u.flags.join('; ') || 'Extracted URL'}`,
      indicator_types: res.riskScore >= 55 ? ['malicious-activity'] : ['anomalous-activity'],
      pattern: `[url:value = '${u.raw.replace(/'/g, "\\'")}']`,
      pattern_type: 'stix',
      valid_from: now,
      confidence: res.confidence,
    });
  }

  if (res.sender && res.sender.includes('@')) {
    const senderId = `indicator--${crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-sender`}`;
    indicatorIds.push(senderId);
    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: senderId,
      created: now,
      modified: now,
      name: 'HexShield Sender IOC',
      pattern: `[email-addr:value = '${res.sender.replace(/'/g, "\\'")}']`,
      pattern_type: 'stix',
      valid_from: now,
      confidence: res.confidence,
    });
  }

  objects.push({
    type: 'note',
    spec_version: '2.1',
    id: `note--${crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-note`}`,
    created: now,
    modified: now,
    abstract: `HexShield Verdict: ${res.verdict} (${res.riskScore}/100)`,
    content: formatIncidentMarkdown(res),
    object_refs: indicatorIds,
  });

  const bundle = {
    type: 'bundle',
    id: bundleId,
    objects,
  };

  triggerDownload(
    `hexshield-stix-ioc-${Date.now()}.json`,
    JSON.stringify(bundle, null, 2),
    'application/json'
  );
}

export function exportRulepackJson(
  allowlist: AllowlistRule[],
  customRules: CustomDetectionRule[],
  weightProfile: EngineWeightProfile
): void {
  const payload = {
    schema: 'hexshield-rulepack-v1',
    exportedAt: new Date().toISOString(),
    weightProfile,
    allowlist,
    customRules,
  };
  triggerDownload(`hexshield-rulepack-${Date.now()}.json`, JSON.stringify(payload, null, 2), 'application/json');
}
