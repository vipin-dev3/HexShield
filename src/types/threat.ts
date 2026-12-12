export type ScanChannel = 'sms' | 'email' | 'url' | 'qr' | 'batch';

export type SingleScanChannel = Exclude<ScanChannel, 'batch'>;

export type ThreatVerdict = 'CLEAN' | 'SUSPICIOUS' | 'SPAM' | 'CRITICAL PHISHING';

export type SignalCategory =
  | 'urgency_social'
  | 'link_domain'
  | 'formatting_payload'
  | 'statistical_nb';

export interface ThreatSignal {
  id: string;
  label: string;
  description: string;
  category: SignalCategory;
  weight: number;
  matchedText?: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | 'safe';
}

export interface HighlightSpan {
  id: string;
  start: number;
  end: number;
  text: string;
  signalId: string;
  category: SignalCategory;
  severity: 'low' | 'medium' | 'high' | 'critical';
  reason: string;
  weight: number;
  isUrl?: boolean;
}

export interface HomoglyphReport {
  hasConfusables: boolean;
  confusableCount: number;
  zeroWidthCount: number;
  decodedUnicodeHost?: string;
  skeletonText?: string;
  scriptsDetected: string[];
}

export interface InspectedUrl {
  raw: string;
  defanged: string;
  protocol: string;
  hostname: string;
  registrableDomain: string;
  tld: string;
  pathAndQuery: string;
  subdomainCount: number;
  isIpAddress: boolean;
  isPunycode: boolean;
  decodedUnicodeHost?: string;
  homoglyphSkeletonHost?: string;
  isShortener: boolean;
  isSuspiciousTld: boolean;
  hasBrandImpersonation: boolean;
  impersonatedBrand?: string;
  hasCredentialPath: boolean;
  isVerifiedOfficial?: boolean;
  riskScore: number;
  flags: string[];
  allowlisted: boolean;
}

export type AuthVerdict = 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'unknown';

export interface EmailHeaderAnalysis {
  hasHeaders: boolean;
  fromAddress?: string;
  fromDomain?: string;
  replyToAddress?: string;
  replyToDomain?: string;
  returnPathAddress?: string;
  returnPathDomain?: string;
  subject?: string;
  date?: string;
  messageId?: string;
  spf: AuthVerdict;
  dkim: AuthVerdict;
  dmarc: AuthVerdict;
  receivedHops: number;
  fromReplyToMismatch: boolean;
  fromReturnPathMismatch: boolean;
  anomalies: string[];
}

export interface CategoryScore {
  category: Exclude<SignalCategory, 'statistical_nb'>;
  label: string;
  score: number;
  rawPoints: number;
  signalCount: number;
}

export interface NBTokenContribution {
  token: string;
  tfidfWeight: number;
  spamLogRatio: number;
}

export interface StatisticalBreakdown {
  spamProbability: number;
  nbContributionPoints: number;
  topSpamTokens: NBTokenContribution[];
  topHamTokens: NBTokenContribution[];
  vocabularySize: number;
  trainingDocsCount: number;
}

export interface AllowlistMatch {
  ruleId: string;
  type: AllowlistRuleType;
  value: string;
  reduction: number;
}

export type AllowlistRuleType = 'domain' | 'sender' | 'keyword';

export interface AllowlistRule {
  id: string;
  type: AllowlistRuleType;
  value: string;
  note?: string;
  enabled: boolean;
  createdAt: string;
}

export type CustomRuleType = 'keyword' | 'regex' | 'domain';

export interface CustomDetectionRule {
  id: string;
  name: string;
  type: CustomRuleType;
  pattern: string;
  weight: number; // 5..50
  severity: 'low' | 'medium' | 'high' | 'critical';
  enabled: boolean;
  createdAt: string;
}

export interface EngineWeightProfile {
  urgencySocial: number; // multiplier 0.5..2.0
  linkDomain: number;
  formattingPayload: number;
  naiveBayes: number;
}

export interface ThreatIntelConfig {
  enableRdap: boolean;
  enableDoh: boolean;
  safeBrowsingApiKey: string;
  virusTotalApiKey: string;
  urlhausAuthKey: string;
}

export interface DomainEnrichmentResult {
  domain: string;
  status: 'idle' | 'loading' | 'done' | 'error';
  checkedAt?: string;
  registrationDate?: string;
  ageDays?: number;
  isNewlyRegistered?: boolean;
  registrar?: string;
  aRecords?: string[];
  mxRecords?: string[];
  hasSpf?: boolean;
  safeBrowsingMatch?: string;
  vtMaliciousCount?: number;
  urlhausThreat?: string;
  errors: string[];
}

export interface ScanInput {
  channel: SingleScanChannel;
  text: string;
  sender?: string;
  subject?: string;
  rawHeaders?: string;
}

export interface ThreatAnalysisResult {
  id: string;
  timestamp: string;
  channel: SingleScanChannel;
  rawText: string;
  sender?: string;
  subject?: string;
  riskScore: number;
  verdict: ThreatVerdict;
  confidence: number;
  signals: ThreatSignal[];
  highlights: HighlightSpan[];
  urls: InspectedUrl[];
  homoglyphs: HomoglyphReport;
  emailHeaders?: EmailHeaderAnalysis;
  categoryBreakdown: CategoryScore[];
  statistical: StatisticalBreakdown;
  allowlistMatches: AllowlistMatch[];
  recommendations: string[];
  summary: string;
}

export interface BatchScanItem {
  index: number;
  input: string;
  result: ThreatAnalysisResult;
}

export interface ScanHistoryEntry {
  id: string;
  timestamp: string;
  channel: SingleScanChannel;
  preview: string;
  rawText: string;
  sender?: string;
  subject?: string;
  rawHeaders?: string;
  riskScore: number;
  verdict: ThreatVerdict;
  confidence: number;
  urlCount: number;
  allowlistMatched: boolean;
  topReason: string;
}

export interface SamplePreset {
  id: string;
  label: string;
  badge: string;
  channel: SingleScanChannel;
  sender?: string;
  subject?: string;
  rawHeaders?: string;
  text: string;
  expectedTone: 'clean' | 'suspicious' | 'threat';
}
