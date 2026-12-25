import { useCallback, useEffect, useMemo, useState } from 'react';
import { CommandHeader } from './components/CommandHeader';
import { MobileNavBar } from './components/MobileNavBar';
import { ModuleSidebar } from './components/ModuleSidebar';
import { WorkspaceModuleId } from './data/modules';
import { LinkSafetyModule } from './components/modules/LinkSafetyModule';
import { MessageEmailModule } from './components/modules/MessageEmailModule';
import { QrQuishingModule } from './components/modules/QrQuishingModule';
import { BatchTriageModule, BatchVerdictFilter } from './components/modules/BatchTriageModule';
import { ThreatReportPanel } from './components/ThreatReportPanel';
import { BottomConsoleTab, ScanHistoryAndRules } from './components/ScanHistoryAndRules';
import { BATCH_SAMPLE_TEXT, SAMPLE_PRESETS } from './data/samplePresets';
import { HexShieldThemeId, THEME_OPTIONS } from './data/themes';
import {
  analyzeThreat,
  DEFAULT_WEIGHT_PROFILE,
  HybridNaiveBayesClassifier,
  inferChannelForBatchLine,
  TrainingSample,
} from './engine/spamAnalyzer';
import { DEFAULT_THREAT_INTEL_CONFIG } from './engine/threatIntel';
import {
  AllowlistRule,
  AllowlistRuleType,
  BatchScanItem,
  CustomDetectionRule,
  CustomRuleType,
  EngineWeightProfile,
  SamplePreset,
  ScanHistoryEntry,
  SingleScanChannel,
  ThreatAnalysisResult,
  ThreatIntelConfig,
} from './types/threat';

const STORAGE_KEYS = {
  HISTORY: 'hexshield.history.v1',
  ALLOWLIST: 'hexshield.allowlist.v1',
  CUSTOM_RULES: 'hexshield.custom_rules.v1',
  WEIGHT_PROFILE: 'hexshield.weight_profile.v1',
  INTEL_CONFIG: 'hexshield.intel_config.v1',
  NB_SAMPLES: 'hexshield.nb_samples.v1',
  THEME: 'hexshield.theme.v1',
};

const DEFAULT_ALLOWLIST: AllowlistRule[] = [
  {
    id: 'rule-default-github',
    type: 'domain',
    value: 'github.com',
    note: 'Trusted developer platform notifications',
    enabled: true,
    createdAt: new Date().toISOString(),
  },
];

function safeLoadJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function toHistoryEntry(res: ThreatAnalysisResult): ScanHistoryEntry {
  const cleanedPreview = res.rawText.replace(/\s+/g, ' ').trim();
  return {
    id: res.id,
    timestamp: res.timestamp,
    channel: res.channel,
    preview: cleanedPreview.length > 110 ? `${cleanedPreview.slice(0, 107)}...` : cleanedPreview,
    rawText: res.rawText,
    sender: res.sender,
    subject: res.subject,
    rawHeaders: undefined,
    riskScore: res.riskScore,
    verdict: res.verdict,
    confidence: res.confidence,
    urlCount: res.urls.length,
    allowlistMatched: res.allowlistMatches.length > 0,
    topReason: res.summary,
  };
}

function moduleForChannel(ch: SingleScanChannel): WorkspaceModuleId {
  if (ch === 'url') return 'link-guard';
  if (ch === 'qr') return 'qr-lab';
  return 'message-email';
}

function getInitialQueryPayload(): {
  module: WorkspaceModuleId;
  channel: SingleScanChannel;
  text: string;
  sender: string;
  subject: string;
  rawHeaders: string;
  presetId: string | null;
} {
  if (typeof window !== 'undefined') {
    const params = new URLSearchParams(window.location.search);
    const payload = params.get('payload');
    if (payload && payload.trim()) {
      const rawCh = params.get('channel');
      const channel: SingleScanChannel =
        rawCh === 'email' || rawCh === 'url' || rawCh === 'qr' || rawCh === 'sms'
          ? rawCh
          : /^https?:\/\//i.test(payload.trim())
          ? 'url'
          : 'sms';
      return {
        module: moduleForChannel(channel),
        channel,
        text: payload,
        sender: params.get('sender') ?? '',
        subject: params.get('subject') ?? '',
        rawHeaders: '',
        presetId: null,
      };
    }
  }

  const initialPreset = SAMPLE_PRESETS[1];
  return {
    module: moduleForChannel(initialPreset.channel),
    channel: initialPreset.channel,
    text: initialPreset.text,
    sender: initialPreset.sender ?? '',
    subject: initialPreset.subject ?? '',
    rawHeaders: initialPreset.rawHeaders ?? '',
    presetId: initialPreset.id,
  };
}

export function App() {
  const initialLaunch = useMemo(() => getInitialQueryPayload(), []);

  const [theme, setTheme] = useState<HexShieldThemeId>(() =>
    safeLoadJson<HexShieldThemeId>(STORAGE_KEYS.THEME, 'arctic-daylight')
  );
  const [activeModule, setActiveModule] = useState<WorkspaceModuleId>(initialLaunch.module);
  const [policySubTab, setPolicySubTab] = useState<BottomConsoleTab>('allowlist');
  const [logSubTab, setLogSubTab] = useState<BottomConsoleTab>('history');

  const [allowlist, setAllowlist] = useState<AllowlistRule[]>(() =>
    safeLoadJson<AllowlistRule[]>(STORAGE_KEYS.ALLOWLIST, DEFAULT_ALLOWLIST)
  );
  const [customRules, setCustomRules] = useState<CustomDetectionRule[]>(() =>
    safeLoadJson<CustomDetectionRule[]>(STORAGE_KEYS.CUSTOM_RULES, [])
  );
  const [weightProfile, setWeightProfile] = useState<EngineWeightProfile>(() =>
    safeLoadJson<EngineWeightProfile>(STORAGE_KEYS.WEIGHT_PROFILE, DEFAULT_WEIGHT_PROFILE)
  );
  const [intelConfig, setIntelConfig] = useState<ThreatIntelConfig>(() =>
    safeLoadJson<ThreatIntelConfig>(STORAGE_KEYS.INTEL_CONFIG, DEFAULT_THREAT_INTEL_CONFIG)
  );
  const [history, setHistory] = useState<ScanHistoryEntry[]>(() =>
    safeLoadJson<ScanHistoryEntry[]>(STORAGE_KEYS.HISTORY, [])
  );
  const [customSamples, setCustomSamples] = useState<TrainingSample[]>(() =>
    safeLoadJson<TrainingSample[]>(STORAGE_KEYS.NB_SAMPLES, [])
  );

  const classifier = useMemo(
    () => new HybridNaiveBayesClassifier(customSamples),
    [customSamples]
  );

  // Module input states
  const [msgChannel, setMsgChannel] = useState<'sms' | 'email'>(
    initialLaunch.channel === 'email' ? 'email' : 'sms'
  );
  const [text, setText] = useState<string>(initialLaunch.text);
  const [urlText, setUrlText] = useState<string>(
    initialLaunch.channel === 'url' ? initialLaunch.text : 'https://github.com/security'
  );
  const [qrText, setQrText] = useState<string>(
    initialLaunch.channel === 'qr' ? initialLaunch.text : ''
  );
  const [sender, setSender] = useState<string>(initialLaunch.sender);
  const [subject, setSubject] = useState<string>(initialLaunch.subject);
  const [rawHeaders, setRawHeaders] = useState<string>(initialLaunch.rawHeaders);

  const [liveScan, setLiveScan] = useState<boolean>(true);
  const [autoVerifyLinkIntel, setAutoVerifyLinkIntel] = useState<boolean>(true);
  const [autoVerifySignal, setAutoVerifySignal] = useState<number>(0);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [activePresetId, setActivePresetId] = useState<string | null>(initialLaunch.presetId);

  // Batch mode state
  const [batchText, setBatchText] = useState<string>(BATCH_SAMPLE_TEXT);
  const [batchResults, setBatchResults] = useState<BatchScanItem[]>([]);
  const [batchFilter, setBatchFilter] = useState<BatchVerdictFilter>('ALL');
  const [selectedBatchIndex, setSelectedBatchIndex] = useState<number | null>(null);

  // Forensic report state
  const [currentResult, setCurrentResult] = useState<ThreatAnalysisResult>(() =>
    analyzeThreat(
      {
        channel: initialLaunch.channel,
        text: initialLaunch.text,
        sender: initialLaunch.sender,
        subject: initialLaunch.subject,
        rawHeaders: initialLaunch.rawHeaders,
      },
      {
        allowlist: safeLoadJson<AllowlistRule[]>(STORAGE_KEYS.ALLOWLIST, DEFAULT_ALLOWLIST),
        customRules: safeLoadJson<CustomDetectionRule[]>(STORAGE_KEYS.CUSTOM_RULES, []),
        weightProfile: safeLoadJson<EngineWeightProfile>(
          STORAGE_KEYS.WEIGHT_PROFILE,
          DEFAULT_WEIGHT_PROFILE
        ),
        classifier: new HybridNaiveBayesClassifier(
          safeLoadJson<TrainingSample[]>(STORAGE_KEYS.NB_SAMPLES, [])
        ),
      }
    )
  );
  const [lastTrainedFeedback, setLastTrainedFeedback] = useState<{
    scanId: string;
    label: 'spam' | 'ham';
  } | null>(null);

  // Apply & persist theme + sync browser theme-color
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    const activeTheme = THEME_OPTIONS.find((t) => t.id === theme);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme && activeTheme) {
      metaTheme.setAttribute('content', activeTheme.swatches[0]);
    }
    try {
      localStorage.setItem(STORAGE_KEYS.THEME, JSON.stringify(theme));
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.ALLOWLIST, JSON.stringify(allowlist));
    } catch {
      // ignore
    }
  }, [allowlist]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.CUSTOM_RULES, JSON.stringify(customRules));
    } catch {
      // ignore
    }
  }, [customRules]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.WEIGHT_PROFILE, JSON.stringify(weightProfile));
    } catch {
      // ignore
    }
  }, [weightProfile]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.INTEL_CONFIG, JSON.stringify(intelConfig));
    } catch {
      // ignore
    }
  }, [intelConfig]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.HISTORY, JSON.stringify(history));
    } catch {
      // ignore
    }
  }, [history]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.NB_SAMPLES, JSON.stringify(customSamples));
    } catch {
      // ignore
    }
  }, [customSamples]);

  const appendHistory = useCallback((results: ThreatAnalysisResult[]) => {
    const newEntries = results.map(toHistoryEntry);
    setHistory((prev) => [...newEntries, ...prev].slice(0, 100));
  }, []);

  const runSingleAnalysis = useCallback(
    (
      targetChannel: SingleScanChannel,
      targetText: string,
      targetSender: string,
      targetSubject: string,
      targetRawHeaders: string,
      recordToHistory: boolean
    ) => {
      if (!targetText.trim()) return;
      const res = analyzeThreat(
        {
          channel: targetChannel,
          text: targetText,
          sender: targetSender,
          subject: targetSubject,
          rawHeaders: targetRawHeaders,
        },
        {
          allowlist,
          customRules,
          weightProfile,
          classifier,
        }
      );
      setCurrentResult(res);
      if (recordToHistory) {
        appendHistory([res]);
      }
    },
    [allowlist, customRules, weightProfile, classifier, appendHistory]
  );

  // Live Scan when Message & EML module is active
  useEffect(() => {
    if (!liveScan || activeModule !== 'message-email' || !text.trim()) return;
    const timer = window.setTimeout(() => {
      runSingleAnalysis(msgChannel, text, sender, subject, rawHeaders, false);
    }, 220);
    return () => window.clearTimeout(timer);
  }, [liveScan, activeModule, msgChannel, text, sender, subject, rawHeaders, runSingleAnalysis]);

  const handleAnalyzeMessage = () => {
    if (!text.trim()) return;
    setIsScanning(true);
    window.setTimeout(() => {
      runSingleAnalysis(msgChannel, text, sender, subject, rawHeaders, true);
      setIsScanning(false);
    }, 160);
  };

  const handleAnalyzeQr = () => {
    if (!qrText.trim()) return;
    setIsScanning(true);
    window.setTimeout(() => {
      runSingleAnalysis('qr', qrText, '', '', '', true);
      setIsScanning(false);
    }, 160);
  };

  const handleCheckLink = (rawUrl: string) => {
    const cleaned = rawUrl.trim();
    if (!cleaned) return;
    setActivePresetId(null);
    setActiveModule('link-guard');
    setUrlText(cleaned);
    setSelectedBatchIndex(null);

    setIsScanning(true);
    window.setTimeout(() => {
      runSingleAnalysis('url', cleaned, '', '', '', true);
      setIsScanning(false);
      if (autoVerifyLinkIntel) {
        setAutoVerifySignal((n) => n + 1);
      }
    }, 140);
  };

  const handleSelectPreset = (preset: SamplePreset) => {
    setActivePresetId(preset.id);
    setSelectedBatchIndex(null);
    const mod = moduleForChannel(preset.channel);
    setActiveModule(mod);

    if (preset.channel === 'url') {
      setUrlText(preset.text);
    } else if (preset.channel === 'qr') {
      setQrText(preset.text);
    } else {
      setMsgChannel(preset.channel);
      setText(preset.text);
      setSender(preset.sender ?? '');
      setSubject(preset.subject ?? '');
      setRawHeaders(preset.rawHeaders ?? '');
    }

    setIsScanning(true);
    window.setTimeout(() => {
      runSingleAnalysis(
        preset.channel,
        preset.text,
        preset.sender ?? '',
        preset.subject ?? '',
        preset.rawHeaders ?? '',
        true
      );
      setIsScanning(false);
    }, 150);
  };

  const handleRunBatch = () => {
    const lines = batchText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return;

    setIsScanning(true);
    window.setTimeout(() => {
      const items: BatchScanItem[] = lines.map((line, idx) => {
        const inferredChannel = inferChannelForBatchLine(line);
        const result = analyzeThreat(
          { channel: inferredChannel, text: line },
          {
            allowlist,
            customRules,
            weightProfile,
            classifier,
          }
        );
        return { index: idx, input: line, result };
      });

      setBatchResults(items);
      if (items.length > 0) {
        const topItem = [...items].sort((a, b) => b.result.riskScore - a.result.riskScore)[0];
        setSelectedBatchIndex(topItem.index);
        setCurrentResult(topItem.result);
        appendHistory(items.map((i) => i.result));
      }
      setIsScanning(false);
    }, 180);
  };

  const handleSelectBatchItem = (item: BatchScanItem) => {
    setSelectedBatchIndex(item.index);
    setCurrentResult(item.result);
  };

  const handleInspectHistoryItem = (entry: ScanHistoryEntry) => {
    setActivePresetId(null);
    setSelectedBatchIndex(null);
    const targetMod = moduleForChannel(entry.channel);
    setActiveModule(targetMod);

    if (entry.channel === 'url') {
      setUrlText(entry.rawText);
    } else if (entry.channel === 'qr') {
      setQrText(entry.rawText);
    } else {
      setMsgChannel(entry.channel);
      setText(entry.rawText);
      setSender(entry.sender ?? '');
      setSubject(entry.subject ?? '');
      setRawHeaders(entry.rawHeaders ?? '');
    }

    runSingleAnalysis(
      entry.channel,
      entry.rawText,
      entry.sender ?? '',
      entry.subject ?? '',
      entry.rawHeaders ?? '',
      false
    );
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const reEvaluateCurrent = (
    nextAllowlist: AllowlistRule[],
    nextCustomRules: CustomDetectionRule[],
    nextWeights: EngineWeightProfile
  ) => {
    if (!currentResult) return;
    const updated = analyzeThreat(
      {
        channel: currentResult.channel,
        text: currentResult.rawText,
        sender: currentResult.sender,
        subject: currentResult.subject,
        rawHeaders,
      },
      {
        allowlist: nextAllowlist,
        customRules: nextCustomRules,
        weightProfile: nextWeights,
        classifier,
      }
    );
    setCurrentResult(updated);
  };

  const handleAddAllowlistRule = (type: AllowlistRuleType, value: string, note?: string) => {
    const normalized = value.trim().toLowerCase();
    const exists = allowlist.some(
      (r) => r.type === type && r.value.trim().toLowerCase() === normalized
    );
    const nextRules = exists
      ? allowlist.map((r) =>
          r.type === type && r.value.trim().toLowerCase() === normalized
            ? { ...r, enabled: true }
            : r
        )
      : [
          {
            id: `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            type,
            value: value.trim(),
            note,
            enabled: true,
            createdAt: new Date().toISOString(),
          },
          ...allowlist,
        ];
    setAllowlist(nextRules);
    reEvaluateCurrent(nextRules, customRules, weightProfile);
  };

  const handleToggleAllowlistRule = (id: string) => {
    const nextRules = allowlist.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r));
    setAllowlist(nextRules);
    reEvaluateCurrent(nextRules, customRules, weightProfile);
  };

  const handleDeleteAllowlistRule = (id: string) => {
    const nextRules = allowlist.filter((r) => r.id !== id);
    setAllowlist(nextRules);
    reEvaluateCurrent(nextRules, customRules, weightProfile);
  };

  const handleAddCustomRule = (
    name: string,
    type: CustomRuleType,
    pattern: string,
    weight: number,
    severity: CustomDetectionRule['severity']
  ) => {
    const newRule: CustomDetectionRule = {
      id: `cr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      type,
      pattern,
      weight,
      severity,
      enabled: true,
      createdAt: new Date().toISOString(),
    };
    const nextCustom = [newRule, ...customRules];
    setCustomRules(nextCustom);
    reEvaluateCurrent(allowlist, nextCustom, weightProfile);
  };

  const handleToggleCustomRule = (id: string) => {
    const nextCustom = customRules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r));
    setCustomRules(nextCustom);
    reEvaluateCurrent(allowlist, nextCustom, weightProfile);
  };

  const handleDeleteCustomRule = (id: string) => {
    const nextCustom = customRules.filter((r) => r.id !== id);
    setCustomRules(nextCustom);
    reEvaluateCurrent(allowlist, nextCustom, weightProfile);
  };

  const handleWeightProfileChange = (nextWeights: EngineWeightProfile) => {
    setWeightProfile(nextWeights);
    reEvaluateCurrent(allowlist, customRules, nextWeights);
  };

  const handleImportRulepack = (
    importedAllowlist: AllowlistRule[],
    importedCustom: CustomDetectionRule[],
    importedWeights?: EngineWeightProfile
  ) => {
    const nextAllowlist = importedAllowlist.length > 0 ? importedAllowlist : allowlist;
    const nextCustom = importedCustom.length > 0 ? importedCustom : customRules;
    const nextWeights = importedWeights ?? weightProfile;
    setAllowlist(nextAllowlist);
    setCustomRules(nextCustom);
    setWeightProfile(nextWeights);
    reEvaluateCurrent(nextAllowlist, nextCustom, nextWeights);
  };

  const handleTrainSample = (sampleText: string, label: 'spam' | 'ham') => {
    const nextSamples = [...customSamples, { text: sampleText, label }];
    setCustomSamples(nextSamples);
    const updatedClassifier = new HybridNaiveBayesClassifier(nextSamples);

    const updated = analyzeThreat(
      {
        channel: currentResult.channel,
        text: currentResult.rawText,
        sender: currentResult.sender,
        subject: currentResult.subject,
        rawHeaders,
      },
      {
        allowlist,
        customRules,
        weightProfile,
        classifier: updatedClassifier,
      }
    );
    setCurrentResult(updated);
    setLastTrainedFeedback({ scanId: updated.id, label });
  };

  const handleResetCalibration = () => {
    setCustomSamples([]);
    setLastTrainedFeedback(null);
    const baseClassifier = new HybridNaiveBayesClassifier([]);
    const updated = analyzeThreat(
      {
        channel: currentResult.channel,
        text: currentResult.rawText,
        sender: currentResult.sender,
        subject: currentResult.subject,
        rawHeaders,
      },
      {
        allowlist,
        customRules,
        weightProfile,
        classifier: baseClassifier,
      }
    );
    setCurrentResult(updated);
  };

  const flaggedThreats = useMemo(
    () =>
      history.filter(
        (h) => h.verdict === 'SPAM' || h.verdict === 'CRITICAL PHISHING' || h.verdict === 'SUSPICIOUS'
      ).length,
    [history]
  );

  const activeRuleCount = useMemo(
    () => allowlist.filter((r) => r.enabled).length + customRules.filter((r) => r.enabled).length,
    [allowlist, customRules]
  );

  const nbStats = useMemo(() => classifier.getStats(), [classifier]);
  const isFullWidthModule = activeModule === 'policy-studio' || activeModule === 'history-intel';

  const handleSelectModule = (mod: WorkspaceModuleId) => {
    setActiveModule(mod);
    if (mod === 'link-guard' && urlText.trim()) {
      runSingleAnalysis('url', urlText, '', '', '', false);
    } else if (mod === 'message-email' && text.trim()) {
      runSingleAnalysis(msgChannel, text, sender, subject, rawHeaders, false);
    } else if (mod === 'qr-lab' && qrText.trim()) {
      runSingleAnalysis('qr', qrText, '', '', '', false);
    }
  };

  return (
    <div className="hx-app-shell flex flex-col">
      <CommandHeader
        totalScans={history.length}
        flaggedThreats={flaggedThreats}
        vocabSize={nbStats.vocabularySize}
        customTrainedCount={customSamples.length}
        theme={theme}
        onThemeChange={setTheme}
      />

      <main className="mx-auto w-full max-w-[1480px] flex-1 px-3 py-4 pb-24 sm:px-6 sm:py-5 md:pb-6">
        <div className="grid gap-4 sm:gap-5 lg:grid-cols-12 items-start">
          {/* Left Module Navigation Rail (md+ screens) */}
          <div className="min-w-0 lg:col-span-3 xl:col-span-2">
            <ModuleSidebar
              activeModule={activeModule}
              onSelectModule={handleSelectModule}
              historyCount={history.length}
              activeRuleCount={activeRuleCount}
            />
          </div>

          {/* Active Feature Module Workspace */}
          <div className="min-w-0 lg:col-span-9 xl:col-span-10">
            {isFullWidthModule ? (
              <ScanHistoryAndRules
                mode={activeModule === 'policy-studio' ? 'policy-studio' : 'history-intel'}
                activeTab={activeModule === 'policy-studio' ? policySubTab : logSubTab}
                onTabChange={(tab) => {
                  if (activeModule === 'policy-studio') setPolicySubTab(tab);
                  else setLogSubTab(tab);
                }}
                history={history}
                onInspectHistoryItem={handleInspectHistoryItem}
                onClearHistory={() => setHistory([])}
                allowlist={allowlist}
                onAddAllowlistRule={handleAddAllowlistRule}
                onToggleAllowlistRule={handleToggleAllowlistRule}
                onDeleteAllowlistRule={handleDeleteAllowlistRule}
                customRules={customRules}
                onAddCustomRule={handleAddCustomRule}
                onToggleCustomRule={handleToggleCustomRule}
                onDeleteCustomRule={handleDeleteCustomRule}
                weightProfile={weightProfile}
                onWeightProfileChange={handleWeightProfileChange}
                onImportRulepack={handleImportRulepack}
                customTrainedCount={customSamples.length}
                onResetCalibration={handleResetCalibration}
                intelConfig={intelConfig}
                onIntelConfigChange={setIntelConfig}
              />
            ) : (
              <div className="grid gap-4 sm:gap-5 xl:grid-cols-12 items-start">
                <div className="min-w-0 xl:col-span-5">
                  {activeModule === 'link-guard' && (
                    <LinkSafetyModule
                      urlText={urlText}
                      onUrlTextChange={setUrlText}
                      onCheckLink={handleCheckLink}
                      onClear={() => setUrlText('')}
                      isScanning={isScanning}
                      autoVerifyLinkIntel={autoVerifyLinkIntel}
                      onAutoVerifyLinkIntelChange={setAutoVerifyLinkIntel}
                      urlPresets={SAMPLE_PRESETS.filter((p) => p.channel === 'url')}
                      activePresetId={activePresetId}
                      onSelectPreset={handleSelectPreset}
                    />
                  )}

                  {activeModule === 'message-email' && (
                    <MessageEmailModule
                      channel={msgChannel}
                      onChannelChange={setMsgChannel}
                      text={text}
                      onTextChange={(val) => {
                        setText(val);
                        setActivePresetId(null);
                      }}
                      sender={sender}
                      onSenderChange={setSender}
                      subject={subject}
                      onSubjectChange={setSubject}
                      rawHeaders={rawHeaders}
                      onRawHeadersChange={setRawHeaders}
                      liveScan={liveScan}
                      onLiveScanChange={setLiveScan}
                      isScanning={isScanning}
                      onAnalyze={handleAnalyzeMessage}
                      onClear={() => {
                        setActivePresetId(null);
                        setText('');
                        setSender('');
                        setSubject('');
                        setRawHeaders('');
                      }}
                      presets={SAMPLE_PRESETS}
                      activePresetId={activePresetId}
                      onSelectPreset={handleSelectPreset}
                    />
                  )}

                  {activeModule === 'qr-lab' && (
                    <QrQuishingModule
                      decodedText={qrText}
                      onDecodedTextChange={setQrText}
                      onAnalyze={handleAnalyzeQr}
                      onClear={() => setQrText('')}
                      isScanning={isScanning}
                    />
                  )}

                  {activeModule === 'batch-triage' && (
                    <BatchTriageModule
                      batchText={batchText}
                      onBatchTextChange={setBatchText}
                      onLoadBatchSample={() => setBatchText(BATCH_SAMPLE_TEXT)}
                      onRunBatch={handleRunBatch}
                      batchResults={batchResults}
                      batchFilter={batchFilter}
                      onBatchFilterChange={setBatchFilter}
                      selectedBatchIndex={selectedBatchIndex}
                      onSelectBatchItem={handleSelectBatchItem}
                    />
                  )}
                </div>

                <div className="min-w-0 xl:col-span-7">
                  <ThreatReportPanel
                    result={currentResult}
                    isScanning={isScanning}
                    onAddAllowlistDomain={(domain) =>
                      handleAddAllowlistRule('domain', domain, 'Added from Threat Report')
                    }
                    onTrainSample={handleTrainSample}
                    lastTrainedFeedback={lastTrainedFeedback}
                    intelConfig={intelConfig}
                    autoVerifySignal={autoVerifySignal}
                  />
                </div>
              </div>
            )}
          </div>
        </div>
      </main>

      <MobileNavBar
        activeModule={activeModule}
        onSelectModule={handleSelectModule}
        historyCount={history.length}
        activeRuleCount={activeRuleCount}
      />
    </div>
  );
}

export default App;
