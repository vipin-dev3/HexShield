import {
  AllowlistMatch,
  AllowlistRule,
  CategoryScore,
  CustomDetectionRule,
  EngineWeightProfile,
  HighlightSpan,
  InspectedUrl,
  NBTokenContribution,
  ScanInput,
  SignalCategory,
  SingleScanChannel,
  StatisticalBreakdown,
  ThreatAnalysisResult,
  ThreatSignal,
  ThreatVerdict,
} from '../types/threat';
import {
  analyzeHomoglyphs,
  decodePunycodeDomain,
  toConfusableSkeleton,
} from './homoglyphDetector';
import { parseRawHeaders } from './emlParser';

// ---------------------------------------------------------------------------
// 1. Default Weight Profile & Trainable Naive Bayes + TF-IDF Classifier
// ---------------------------------------------------------------------------

export const DEFAULT_WEIGHT_PROFILE: EngineWeightProfile = {
  urgencySocial: 1,
  linkDomain: 1,
  formattingPayload: 1,
  naiveBayes: 1,
};

export interface TrainingSample {
  text: string;
  label: 'spam' | 'ham';
}

const DEFAULT_TRAINING_CORPUS: TrainingSample[] = [
  // Spam / Phishing / Smishing
  { label: 'spam', text: 'URGENT your bank account has been suspended verify your identity immediately within 24 hours' },
  { label: 'spam', text: 'USPS parcel held at customs unpaid clearance fee confirm address redelivery link' },
  { label: 'spam', text: 'FINAL WARNING unauthorized sign in detected click to restore account closure' },
  { label: 'spam', text: 'Congratulations you won a free gift card claim your cash prize now limited time' },
  { label: 'spam', text: 'Verify your 6-digit OTP PIN and SSN to unlock your wallet and avoid permanent suspension' },
  { label: 'spam', text: 'DHL delivery failed unpaid customs tax fee pay immediately to avoid package return' },
  { label: 'spam', text: 'Action required unusual login attempt reset password credentials secure verification' },
  { label: 'spam', text: 'Claim your $500 voucher before midnight tonight exclusive offer click link now' },
  { label: 'spam', text: 'PayPal account limited confirm bank details routing number and cvv immediately' },
  { label: 'spam', text: 'IRS tax refund pending submit personal details and social security number' },
  { label: 'spam', text: 'Crypto wallet seed phrase verification required urgent security upgrade' },
  { label: 'spam', text: 'Microsoft 365 password expires today sign in immediately to keep your mailbox' },
  { label: 'spam', text: 'Netflix billing failed update payment card details within 12 hours' },
  { label: 'spam', text: 'You have 1 unread voice message from bank fraud department verify otp code' },
  { label: 'spam', text: 'Earn $4000 weekly working from home no experience wire transfer bonus' },
  { label: 'spam', text: 'Apple ID locked due to suspicious activity login verify credentials immediately' },
  { label: 'spam', text: 'FedEx customs duty invoice unpaid click tracking link to schedule redelivery' },
  { label: 'spam', text: 'URGENT WIRE TRANSFER authorization needed reply with passcode and pin' },
  { label: 'spam', text: 'Free iphone giveaway winner selected claim prize before offer expires' },
  { label: 'spam', text: 'Binance withdrawal requested if not you cancel immediately via secure link' },
  { label: 'spam', text: 'Your mobile number won lottery cash reward contact claim agent on whatsapp' },
  { label: 'spam', text: 'Court summons unpaid toll violation pay fine immediately to avoid warrant' },

  // Ham / Legitimate Messages
  { label: 'ham', text: 'Your order has shipped and is scheduled for delivery tomorrow between 2 PM and 5 PM' },
  { label: 'ham', text: 'Team standup moved to 10:30 AM in Room 4B please bring sprint planning notes' },
  { label: 'ham', text: 'Reminder your dental appointment is confirmed for Monday at 9:15 AM' },
  { label: 'ham', text: 'Weekly Dependabot security digest opened 2 maintenance pull requests in your repository' },
  { label: 'ham', text: 'Hey are we still meeting for lunch near the office around noon today' },
  { label: 'ham', text: 'Attached is the Q3 engineering roadmap and architecture review summary for tomorrow' },
  { label: 'ham', text: 'Your monthly utility statement is ready to view in your customer portal' },
  { label: 'ham', text: 'Thank you for your purchase receipt #48219 has been emailed to your address' },
  { label: 'ham', text: 'Flight AA412 boarding begins at Gate B14 at 6:40 PM have a pleasant trip' },
  { label: 'ham', text: 'Your prescription is ready for pickup at the neighborhood pharmacy until 8 PM' },
  { label: 'ham', text: 'Hi mom I landed safely and will call you once I get to the hotel' },
  { label: 'ham', text: 'Code review feedback left on pull request #142 looks clean ready to merge' },
  { label: 'ham', text: 'Quarterly town hall recording and slide deck are now available on the intranet' },
  { label: 'ham', text: 'Your library book is due back on Friday renew online if you need extra days' },
  { label: 'ham', text: 'Two-factor sign in from Chrome on macOS approved if this was you no action needed' },
  { label: 'ham', text: 'Invoice #1084 paid in full thank you for your continued partnership' },
  { label: 'ham', text: 'Package delivered to front porch at 1:12 PM track inside the official app' },
  { label: 'ham', text: 'Reply STOP to opt out of SMS shipping notifications from Northwind Store' },
  { label: 'ham', text: 'Please review the updated release checklist before deploying to staging' },
  { label: 'ham', text: 'Your subscription renewed for $12.99 on April 15 view billing history in settings' },
];

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'had', 'her', 'was',
  'one', 'our', 'out', 'has', 'his', 'how', 'its', 'may', 'new', 'now', 'old', 'see',
  'two', 'way', 'who', 'did', 'get', 'let', 'put', 'say', 'she', 'too', 'use', 'with',
  'that', 'this', 'from', 'they', 'will', 'have', 'been', 'were', 'what', 'when', 'your',
  'into', 'than', 'then', 'them', 'some', 'more', 'only', 'also', 'back', 'just', 'very',
  'http', 'https', 'www', 'com',
]);

export function tokenizeForNB(text: string): string[] {
  const { skeleton } = toConfusableSkeleton(text);
  const normalized = skeleton
    .toLowerCase()
    .replace(/https?:\/\/\S+/g, ' __url__ ')
    .replace(/\b\d{4,8}\b/g, ' __num__ ')
    .replace(/[$€£]\s*\d+(?:[.,]\d+)?/g, ' __currency__ ');

  const rawTokens = normalized.match(/[a-z0-9_]{2,}/g) ?? [];
  return rawTokens.filter((tok) => !STOP_WORDS.has(tok) && tok.length <= 28);
}

interface TrainedNBModel {
  spamPriorLog: number;
  hamPriorLog: number;
  vocab: Set<string>;
  idf: Map<string, number>;
  spamLogLikelihood: Map<string, number>;
  hamLogLikelihood: Map<string, number>;
  spamDefaultLog: number;
  hamDefaultLog: number;
  trainingDocsCount: number;
}

export class HybridNaiveBayesClassifier {
  private customSamples: TrainingSample[] = [];
  private model: TrainedNBModel;

  constructor(initialCustomSamples: TrainingSample[] = []) {
    this.customSamples = [...initialCustomSamples];
    this.model = this.train([...DEFAULT_TRAINING_CORPUS, ...this.customSamples]);
  }

  public addTrainingSample(text: string, label: 'spam' | 'ham'): void {
    const trimmed = text.trim();
    if (!trimmed) return;
    this.customSamples.push({ text: trimmed, label });
    this.model = this.train([...DEFAULT_TRAINING_CORPUS, ...this.customSamples]);
  }

  public setCustomSamples(samples: TrainingSample[]): void {
    this.customSamples = [...samples];
    this.model = this.train([...DEFAULT_TRAINING_CORPUS, ...this.customSamples]);
  }

  public getCustomSamples(): TrainingSample[] {
    return [...this.customSamples];
  }

  public getStats(): { vocabularySize: number; trainingDocsCount: number; customSamplesCount: number } {
    return {
      vocabularySize: this.model.vocab.size,
      trainingDocsCount: this.model.trainingDocsCount,
      customSamplesCount: this.customSamples.length,
    };
  }

  private train(corpus: TrainingSample[]): TrainedNBModel {
    const vocab = new Set<string>();
    const docFreq = new Map<string, number>();
    const docTokens: { label: 'spam' | 'ham'; tf: Map<string, number> }[] = [];

    let spamDocs = 0;
    let hamDocs = 0;

    for (const sample of corpus) {
      if (sample.label === 'spam') spamDocs += 1;
      else hamDocs += 1;

      const tokens = tokenizeForNB(sample.text);
      const tf = new Map<string, number>();
      const seen = new Set<string>();

      for (const tok of tokens) {
        vocab.add(tok);
        tf.set(tok, (tf.get(tok) ?? 0) + 1);
        if (!seen.has(tok)) {
          seen.add(tok);
          docFreq.set(tok, (docFreq.get(tok) ?? 0) + 1);
        }
      }
      docTokens.push({ label: sample.label, tf });
    }

    const totalDocs = Math.max(1, corpus.length);
    const idf = new Map<string, number>();
    for (const term of vocab) {
      const df = docFreq.get(term) ?? 0;
      idf.set(term, Math.log((totalDocs + 1) / (df + 1)) + 1);
    }

    const spamTfIdfSum = new Map<string, number>();
    const hamTfIdfSum = new Map<string, number>();
    let totalSpamWeight = 0;
    let totalHamWeight = 0;

    for (const doc of docTokens) {
      const len = Math.max(1, Array.from(doc.tf.values()).reduce((a, b) => a + b, 0));
      for (const [term, count] of doc.tf.entries()) {
        const weight = (count / len) * (idf.get(term) ?? 1);
        if (doc.label === 'spam') {
          spamTfIdfSum.set(term, (spamTfIdfSum.get(term) ?? 0) + weight);
          totalSpamWeight += weight;
        } else {
          hamTfIdfSum.set(term, (hamTfIdfSum.get(term) ?? 0) + weight);
          totalHamWeight += weight;
        }
      }
    }

    const alpha = 0.5;
    const vocabSize = Math.max(1, vocab.size);
    const spamDenom = totalSpamWeight + alpha * vocabSize;
    const hamDenom = totalHamWeight + alpha * vocabSize;

    const spamLogLikelihood = new Map<string, number>();
    const hamLogLikelihood = new Map<string, number>();

    for (const term of vocab) {
      spamLogLikelihood.set(term, Math.log(((spamTfIdfSum.get(term) ?? 0) + alpha) / spamDenom));
      hamLogLikelihood.set(term, Math.log(((hamTfIdfSum.get(term) ?? 0) + alpha) / hamDenom));
    }

    return {
      spamPriorLog: Math.log((spamDocs + 0.5) / (totalDocs + 1)),
      hamPriorLog: Math.log((hamDocs + 0.5) / (totalDocs + 1)),
      vocab,
      idf,
      spamLogLikelihood,
      hamLogLikelihood,
      spamDefaultLog: Math.log(alpha / spamDenom),
      hamDefaultLog: Math.log(alpha / hamDenom),
      trainingDocsCount: totalDocs,
    };
  }

  public classify(text: string): StatisticalBreakdown {
    const tokens = tokenizeForNB(text);
    const tf = new Map<string, number>();
    for (const tok of tokens) {
      tf.set(tok, (tf.get(tok) ?? 0) + 1);
    }

    let spamLogScore = this.model.spamPriorLog;
    let hamLogScore = this.model.hamPriorLog;
    const tokenContributions: NBTokenContribution[] = [];

    const docLen = Math.max(1, tokens.length);
    for (const [term, count] of tf.entries()) {
      if (!this.model.vocab.has(term)) continue;
      const termIdf = this.model.idf.get(term) ?? 1;
      const tfidfWeight = (count / docLen) * termIdf;
      const scaledWeight = Math.min(2.5, tfidfWeight * 6.5);

      const sLog = this.model.spamLogLikelihood.get(term) ?? this.model.spamDefaultLog;
      const hLog = this.model.hamLogLikelihood.get(term) ?? this.model.hamDefaultLog;

      spamLogScore += scaledWeight * sLog;
      hamLogScore += scaledWeight * hLog;

      const spamLogRatio = (sLog - hLog) * scaledWeight;
      if (!term.startsWith('__')) {
        tokenContributions.push({
          token: term,
          tfidfWeight: Number(tfidfWeight.toFixed(3)),
          spamLogRatio: Number(spamLogRatio.toFixed(3)),
        });
      }
    }

    const maxLog = Math.max(spamLogScore, hamLogScore);
    const spamExp = Math.exp(spamLogScore - maxLog);
    const hamExp = Math.exp(hamLogScore - maxLog);
    const spamProbability = spamExp / (spamExp + hamExp);

    const topSpamTokens = tokenContributions
      .filter((t) => t.spamLogRatio > 0.08)
      .sort((a, b) => b.spamLogRatio - a.spamLogRatio)
      .slice(0, 6);

    const topHamTokens = tokenContributions
      .filter((t) => t.spamLogRatio < -0.08)
      .sort((a, b) => a.spamLogRatio - b.spamLogRatio)
      .slice(0, 5);

    const matchedVocabTokens = tokenContributions.length;
    const nbContributionPoints =
      matchedVocabTokens === 0
        ? 0
        : Math.round(Math.max(0, spamProbability - 0.35) * (28 / 0.65));

    return {
      spamProbability: matchedVocabTokens === 0 ? 0.5 : Number(spamProbability.toFixed(4)),
      nbContributionPoints,
      topSpamTokens,
      topHamTokens,
      vocabularySize: this.model.vocab.size,
      trainingDocsCount: this.model.trainingDocsCount,
    };
  }
}

export const defaultClassifier = new HybridNaiveBayesClassifier();

// ---------------------------------------------------------------------------
// 2. URL & Domain Risk Inspector (100% offline, non-navigable)
// ---------------------------------------------------------------------------

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'cutt.ly', 'is.gd',
  'ow.ly', 'tiny.cc', 'shorturl.at', 'rebrand.ly', 'buff.ly', 't.ly', 'soo.gd',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'work', 'zip', 'mov',
  'club', 'buzz', 'icu', 'loan', 'cam', 'support', 'surf', 'rest', 'monster',
  'fit', 'review', 'bid', 'stream', 'download',
]);

const BRAND_DOMAINS: { brand: string; patterns: RegExp[]; officialDomains: string[] }[] = [
  { brand: 'PayPal', patterns: [/paypa[l1]/i], officialDomains: ['paypal.com', 'paypal.me'] },
  { brand: 'Chase', patterns: [/chase/i], officialDomains: ['chase.com'] },
  { brand: 'Microsoft', patterns: [/m[i1]crosoft|rnicrosoft|microsoftonline/i], officialDomains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com'] },
  { brand: 'Apple', patterns: [/app[l1]e|icloud/i], officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'Amazon', patterns: [/amaz[o0]n/i], officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amzn.to'] },
  { brand: 'USPS', patterns: [/usps/i], officialDomains: ['usps.com'] },
  { brand: 'DHL', patterns: [/\bdhl\b|dhl[-_]/i], officialDomains: ['dhl.com'] },
  { brand: 'FedEx', patterns: [/fedex/i], officialDomains: ['fedex.com'] },
  { brand: 'Google', patterns: [/g[o0]{2}gle/i], officialDomains: ['google.com', 'accounts.google.com'] },
  { brand: 'Netflix', patterns: [/netfl[i1]x/i], officialDomains: ['netflix.com'] },
  { brand: 'Bank of America', patterns: [/bankofamerica|bofa/i], officialDomains: ['bankofamerica.com'] },
  { brand: 'Wells Fargo', patterns: [/wellsfargo/i], officialDomains: ['wellsfargo.com'] },
  { brand: 'Coinbase', patterns: [/c[o0]inbase/i], officialDomains: ['coinbase.com'] },
  { brand: 'Binance', patterns: [/b[i1]nance/i], officialDomains: ['binance.com'] },
];

const KNOWN_TRUSTED_DOMAINS = new Set([
  'google.com', 'accounts.google.com', 'youtube.com', 'github.com', 'microsoft.com',
  'microsoftonline.com', 'live.com', 'office.com', 'apple.com', 'icloud.com',
  'amazon.com', 'amazon.co.uk', 'amazon.in', 'paypal.com', 'chase.com',
  'bankofamerica.com', 'wellsfargo.com', 'netflix.com', 'usps.com', 'dhl.com',
  'fedex.com', 'coinbase.com', 'binance.com', 'wikipedia.org', 'stackoverflow.com',
  'linkedin.com', 'cloudflare.com', 'stripe.com', 'openai.com', 'vercel.com',
  'mozilla.org', 'npmjs.com',
]);

const CREDENTIAL_PATH_REGEX = /\/(login|signin|sign-in|auth|verify|secure|restore|suspend|confirm|wallet|otp|pin|update|account|password|oauth2|claim|pay)\b|[?&](urgent|redirect|token|session|verify|otp|pass)=/i;

const SUBDOMAIN_LURE_REGEX = /\b(login|signin|secure|verify|account|auth|checkpoint|support|update|billing|wallet|alert)\b/i;

export function defangUrl(raw: string): string {
  return raw
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) {
    return clean;
  }
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  if (['co', 'com', 'org', 'net', 'gov', 'ac'].includes(secondLast) && last.length === 2 && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export interface ExtractedUrlMatch {
  raw: string;
  start: number;
  end: number;
}

export function extractUrlsWithOffsets(text: string): ExtractedUrlMatch[] {
  const matches: ExtractedUrlMatch[] = [];
  const urlRegex = /(?:(?:https?|hxxps?):\/\/[^\s<>"')\]}]+)|(?:\b(?:[a-z0-9-]+\.)+(?:com|net|org|edu|gov|io|co|uk|de|xyz|top|tk|ml|ga|cf|gq|click|work|zip|mov|club|buzz|icu|info|ly|me|in|ai|app|dev)(?:\/[^\s<>"')\]}]*)?)/gi;

  let m: RegExpExecArray | null;
  while ((m = urlRegex.exec(text)) !== null) {
    let raw = m[0];
    while (/[.,;:!?)]$/.test(raw)) {
      raw = raw.slice(0, -1);
    }
    if (!raw || (raw.includes('@') && !/^https?:\/\//i.test(raw) && !/^hxxps?:\/\//i.test(raw))) {
      continue;
    }
    if (m.index > 0 && text[m.index - 1] === '@') {
      continue;
    }
    matches.push({
      raw,
      start: m.index,
      end: m.index + raw.length,
    });
  }

  return matches;
}

export function inspectUrl(rawUrl: string, allowlist: AllowlistRule[]): InspectedUrl {
  const normalizedForParse = rawUrl
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://');
  const withScheme = /^https?:\/\//i.test(normalizedForParse)
    ? normalizedForParse
    : `http://${normalizedForParse}`;

  let protocol = 'http:';
  let hostname = '';
  let pathAndQuery = '/';
  let hasAtTrick = false;

  try {
    const parsed = new URL(withScheme);
    protocol = /^https?:\/\//i.test(normalizedForParse) ? parsed.protocol : 'implicit';
    hostname = parsed.hostname.toLowerCase();
    pathAndQuery = `${parsed.pathname || '/'}${parsed.search || ''}`;
    hasAtTrick = Boolean(parsed.username || parsed.password);
  } catch {
    const hostPart = normalizedForParse.replace(/^https?:\/\//i, '').split('/')[0] ?? '';
    hostname = hostPart.toLowerCase();
  }

  const registrableDomain = getRegistrableDomain(hostname);
  const parts = hostname.split('.').filter(Boolean);
  const tld = parts.length > 1 ? parts[parts.length - 1] : '';
  const subdomainParts = parts.slice(0, Math.max(0, parts.length - 2));
  const subdomainCount = subdomainParts.length;

  const isIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.startsWith('[') || hostname.includes(':');
  const isPunycode = hostname.includes('xn--');
  const decodedUnicodeHost = isPunycode ? decodePunycodeDomain(hostname) : undefined;
  const hostForSkeleton = decodedUnicodeHost ?? hostname;
  const skeletonInfo = toConfusableSkeleton(hostForSkeleton);
  const homoglyphSkeletonHost =
    skeletonInfo.confusableCount > 0 ? skeletonInfo.skeleton : undefined;

  const isShortener = URL_SHORTENERS.has(registrableDomain) || URL_SHORTENERS.has(hostname);
  const isSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const hasCredentialPath = CREDENTIAL_PATH_REGEX.test(pathAndQuery);
  const hasOpenRedirect = /[?&](?:redirect|next|url|target)=https?:/i.test(pathAndQuery);
  const isOfficialTrusted =
    (KNOWN_TRUSTED_DOMAINS.has(registrableDomain) || KNOWN_TRUSTED_DOMAINS.has(hostname)) &&
    !isPunycode &&
    !homoglyphSkeletonHost &&
    !hasAtTrick;

  // Brand impersonation check (runs against both raw hostname and homoglyph skeleton)
  let hasBrandImpersonation = false;
  let impersonatedBrand: string | undefined;
  const candidatesToCheck = [
    hostname.replace(/\.[a-z0-9-]+$/, ''),
    (homoglyphSkeletonHost ?? '').replace(/\.[a-z0-9-]+$/, ''),
  ].filter(Boolean);

  for (const entry of BRAND_DOMAINS) {
    if (candidatesToCheck.some((cand) => entry.patterns.some((p) => p.test(cand)))) {
      const isOfficial = entry.officialDomains.some(
        (official) => registrableDomain === official || hostname.endsWith(`.${official}`)
      );
      if (!isOfficial) {
        hasBrandImpersonation = true;
        impersonatedBrand = entry.brand;
        break;
      }
    }
  }

  // Allowlist check for domain
  const allowlisted = allowlist.some((rule) => {
    if (!rule.enabled || rule.type !== 'domain') return false;
    const ruleDomain = rule.value.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (!ruleDomain) return false;
    return hostname === ruleDomain || registrableDomain === ruleDomain || hostname.endsWith(`.${ruleDomain}`);
  });

  const flags: string[] = [];
  let riskScore = 0;

  if (isIpAddress) {
    flags.push('Direct IP host instead of domain name');
    riskScore += 36;
  }
  if (isPunycode) {
    flags.push(
      decodedUnicodeHost && decodedUnicodeHost !== hostname
        ? `IDN Punycode (xn--) → ${decodedUnicodeHost}`
        : 'IDN Punycode (xn--) lookalike encoding'
    );
    riskScore += 38;
  }
  if (homoglyphSkeletonHost) {
    flags.push(`Unicode homoglyph confusable → ${homoglyphSkeletonHost}`);
    riskScore += 28;
  }
  if (hasBrandImpersonation) {
    flags.push(`Possible ${impersonatedBrand} brand impersonation`);
    riskScore += 36;
  }
  if (isSuspiciousTld) {
    flags.push(`High-risk / commonly abused TLD (.${tld})`);
    riskScore += 22;
  }
  if (isShortener) {
    flags.push('Obfuscated destination via URL shortener');
    riskScore += 22;
  }
  if (subdomainCount >= 2 || subdomainParts.some((s) => SUBDOMAIN_LURE_REGEX.test(s))) {
    if (!isOfficialTrusted) {
      flags.push(`Suspicious subdomain nesting (${subdomainCount} subdomain${subdomainCount === 1 ? '' : 's'})`);
      riskScore += subdomainCount >= 2 ? 18 : 12;
    }
  }
  if (hasCredentialPath && !isOfficialTrusted) {
    flags.push('Urgent login / credential-harvesting URL path');
    riskScore += 18;
  }
  if (hasOpenRedirect) {
    flags.push('External redirect query parameter detected');
    riskScore += 16;
  }
  if (protocol === 'http:') {
    flags.push('Unencrypted HTTP transport');
    riskScore += 10;
  }
  if (hasAtTrick) {
    flags.push('Embedded @ credential-masking redirect syntax');
    riskScore += 30;
  }
  if (hostname.length > 42 && !isOfficialTrusted) {
    flags.push('Unusually long deceptive hostname');
    riskScore += 10;
  }

  if (allowlisted) {
    riskScore = Math.max(0, riskScore - 55);
  }

  return {
    raw: rawUrl,
    defanged: defangUrl(rawUrl),
    protocol,
    hostname,
    registrableDomain,
    tld,
    pathAndQuery,
    subdomainCount,
    isIpAddress,
    isPunycode,
    decodedUnicodeHost,
    homoglyphSkeletonHost,
    isShortener,
    isSuspiciousTld,
    hasBrandImpersonation,
    impersonatedBrand,
    hasCredentialPath,
    isVerifiedOfficial: isOfficialTrusted && protocol === 'https:',
    riskScore: Math.min(100, riskScore),
    flags,
    allowlisted,
  };
}

// ---------------------------------------------------------------------------
// 3. Lexical & Structural Heuristic Rules
// ---------------------------------------------------------------------------

interface LexicalRule {
  id: string;
  label: string;
  description: string;
  category: Exclude<SignalCategory, 'statistical_nb'>;
  regex: RegExp;
  weight: number;
  severity: 'low' | 'medium' | 'high' | 'critical';
}

const LEXICAL_RULES: LexicalRule[] = [
  {
    id: 'urg-account-threat',
    label: 'Account Suspension / Lock Threat',
    description: 'Coerces quick action by threatening account suspension, lock, or permanent closure.',
    category: 'urgency_social',
    regex: /\b(account\s+(?:is\s+|has\s+been\s+|will\s+be\s+)?(?:suspended|locked|restricted|limited|terminated|disabled|deactivated)|permanent\s+closure|temporarily\s+suspended|avoid\s+(?:closure|suspension|return))\b/gi,
    weight: 22,
    severity: 'high',
  },
  {
    id: 'urg-time-pressure',
    label: 'Artificial Time Pressure',
    description: 'Creates panic with short deadlines or urgent warnings to bypass careful verification.',
    category: 'urgency_social',
    regex: /\b(within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|immediately|urgent(?:ly)?|action\s+required|final\s+warning|act\s+now|before\s+midnight|expires?\s+(?:today|tonight|soon)|limited\s+spots)\b/gi,
    weight: 16,
    severity: 'medium',
  },
  {
    id: 'urg-unusual-activity',
    label: 'Security Alert Pretext',
    description: 'Uses an alleged unauthorized sign-in or fraud alert to lure the target into clicking.',
    category: 'urgency_social',
    regex: /\b(unusual\s+(?:sign[\s-]?in|activity|login)|unauthorized\s+(?:wire|activity|access|transaction)|fraud\s+department|security\s+alert)\b/gi,
    weight: 16,
    severity: 'medium',
  },
  {
    id: 'urg-parcel-customs',
    label: 'Parcel / Customs Fee Pretext',
    description: 'Classic smishing pretext claiming a delivery is held for an unpaid customs or redelivery fee.',
    category: 'urgency_social',
    regex: /\b(held\s+at\s+customs|unpaid\s+(?:[\w$€£.]+\s+)*(?:customs|clearance|delivery|postage|toll)\s*fee|redelivery|parcel\s+#?\w*\s+is\s+held|postal\s+notice|package\s+will\s+be\s+returned)\b/gi,
    weight: 24,
    severity: 'high',
  },
  {
    id: 'urg-prize-reward',
    label: 'Prize / Windfall Lure',
    description: 'Promises an unexpected prize, gift card, voucher, or cash reward to entice clicks.',
    category: 'urgency_social',
    regex: /\b(congratulations|you(?:'ve|\s+have)?\s+won|free\s+(?:gift\s*card|iphone|prize)|claim\s+(?:your|now)|loyalty\s+voucher|cash\s+reward|lottery\s+winner|flash\s+offer)\b/gi,
    weight: 20,
    severity: 'high',
  },
  {
    id: 'pay-credential-harvest',
    label: 'Sensitive Credential / PII Request',
    description: 'Asks for OTPs, PINs, passwords, SSNs, or banking/seed credentials outside trusted flows.',
    category: 'formatting_payload',
    regex: /\b(ssn|social\s+security|(?:\d-digit\s+)?otp|passcode|pin\b|cvv|seed\s+phrase|recovery\s+phrase|routing\s+number|verify\s+(?:your\s+)?(?:identity|credentials|password|account|address))\b/gi,
    weight: 24,
    severity: 'critical',
  },
  {
    id: 'pay-currency-bait',
    label: 'Small-Fee / High-Value Currency Bait',
    description: 'Combines explicit monetary amounts or crypto/gift-card references with call-to-action lures.',
    category: 'formatting_payload',
    regex: /(?:[$€£]\s*\d{1,5}(?:[.,]\d{2})?|\b(?:wire\s+transfer|gift\s+card|bitcoin|usdt)\b)/gi,
    weight: 10,
    severity: 'low',
  },
  {
    id: 'pay-shouting-punct',
    label: 'Aggressive Caps / Punctuation',
    description: 'Uses excessive exclamation marks or shouting uppercase tokens common in spam blasts.',
    category: 'formatting_payload',
    regex: /(?:!{2,}|\b[A-Z]{5,}(?:\s+[A-Z]{4,}){1,}\b)/g,
    weight: 9,
    severity: 'low',
  },
];

// ---------------------------------------------------------------------------
// 4. Main Analysis Entry Point
// ---------------------------------------------------------------------------

export interface AnalyzeOptions {
  allowlist?: AllowlistRule[];
  customRules?: CustomDetectionRule[];
  weightProfile?: EngineWeightProfile;
  classifier?: HybridNaiveBayesClassifier;
}

function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function resolveOverlappingHighlights(spans: HighlightSpan[]): HighlightSpan[] {
  const severityRank: Record<HighlightSpan['severity'], number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
  };

  const sorted = [...spans].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    if (severityRank[b.severity] !== severityRank[a.severity]) {
      return severityRank[b.severity] - severityRank[a.severity];
    }
    return b.end - b.start - (a.end - a.start);
  });

  const accepted: HighlightSpan[] = [];
  for (const span of sorted) {
    const overlaps = accepted.some((existing) => span.start < existing.end && span.end > existing.start);
    if (!overlaps) {
      accepted.push(span);
    }
  }
  return accepted;
}

function verdictFromScore(score: number): ThreatVerdict {
  if (score >= 80) return 'CRITICAL PHISHING';
  if (score >= 55) return 'SPAM';
  if (score >= 25) return 'SUSPICIOUS';
  return 'CLEAN';
}

function buildRecommendations(
  verdict: ThreatVerdict,
  urls: InspectedUrl[],
  signals: ThreatSignal[],
  allowlistMatches: AllowlistMatch[],
  hasEmailAuthFailures: boolean
): string[] {
  const recs: string[] = [];

  if (verdict === 'CRITICAL PHISHING' || verdict === 'SPAM') {
    recs.push('Do not click any embedded links, scan QR codes, or reply to the sender.');
    if (urls.some((u) => u.hasBrandImpersonation || u.isPunycode || u.homoglyphSkeletonHost)) {
      recs.push('Navigate directly to the organization’s official website or mobile app instead of using the message link.');
    }
    if (hasEmailAuthFailures) {
      recs.push('Email authentication failed or Reply-To spoofing was detected—quarantine the message at your mail gateway.');
    }
    if (signals.some((s) => s.id === 'pay-credential-harvest')) {
      recs.push('Never share OTP codes, PINs, passwords, or SSNs via SMS, email, or external web forms.');
    }
    recs.push('Block the sender/domain and export an Incident Summary or STIX IOC bundle for your security queue.');
    return recs;
  }

  if (verdict === 'SUSPICIOUS') {
    recs.push('Treat with caution: independently verify the sender via a known phone number or official app.');
    if (urls.some((u) => u.isShortener)) {
      recs.push('Avoid blind URL shorteners; inspect or expand the destination domain before visiting.');
    }
    if (urls.length > 0) {
      recs.push('Use Live Domain Intel (RDAP/DNS) in the URL breakdown card to verify domain age and MX/SPF records.');
    }
    recs.push('If this is a known trusted contact or vendor, add their domain or sender to the Allowlist.');
    return recs;
  }

  if (allowlistMatches.length > 0) {
    recs.push('Allowlist rule matched: message aligns with a trusted sender, domain, or keyword policy.');
  } else {
    recs.push('No high-risk phishing or spam indicators detected; safe to archive or process normally.');
  }
  recs.push('Maintain standard caution if the sender later requests sensitive credentials or urgent payments.');
  return recs;
}

export function analyzeThreat(
  input: ScanInput,
  allowlistArg: AllowlistRule[] | AnalyzeOptions = [],
  classifierArg: HybridNaiveBayesClassifier = defaultClassifier
): ThreatAnalysisResult {
  const opts: AnalyzeOptions = Array.isArray(allowlistArg)
    ? { allowlist: allowlistArg, classifier: classifierArg }
    : allowlistArg;

  const allowlist = opts.allowlist ?? [];
  const customRules = opts.customRules ?? [];
  const weights = opts.weightProfile ?? DEFAULT_WEIGHT_PROFILE;
  const classifier = opts.classifier ?? classifierArg;

  const rawText = input.text ?? '';
  const emailHeaders = input.rawHeaders?.trim()
    ? parseRawHeaders(input.rawHeaders)
    : undefined;
  const sender = (input.sender?.trim() || emailHeaders?.fromAddress) || undefined;
  const subject = (input.subject?.trim() || emailHeaders?.subject) || undefined;
  const combinedText = [subject, rawText].filter(Boolean).join('\n');

  const signals: ThreatSignal[] = [];
  const rawHighlights: HighlightSpan[] = [];

  // A. URL Extraction & Domain Inspection
  const urlMatches = extractUrlsWithOffsets(rawText);
  const inspectedUrls: InspectedUrl[] = urlMatches.map((m) => inspectUrl(m.raw, allowlist));

  urlMatches.forEach((match, idx) => {
    const inspected = inspectedUrls[idx];
    const urlSeverity: HighlightSpan['severity'] =
      inspected.riskScore >= 55
        ? 'critical'
        : inspected.riskScore >= 30
        ? 'high'
        : inspected.riskScore >= 12
        ? 'medium'
        : 'low';

    if (inspected.flags.length > 0 && !inspected.allowlisted) {
      const sigId = `url-risk-${idx}`;
      const urlPoints = Math.round(inspected.riskScore * 0.55 * weights.linkDomain);
      signals.push({
        id: sigId,
        label: inspected.hasBrandImpersonation
          ? `Lookalike Domain (${inspected.impersonatedBrand})`
          : inspected.isPunycode
          ? 'Punycode Lookalike URL (xn--)'
          : inspected.homoglyphSkeletonHost
          ? 'Unicode Homoglyph Domain'
          : inspected.isIpAddress
          ? 'Direct IP Host URL'
          : inspected.isShortener
          ? 'Shortened / Obfuscated URL'
          : 'Suspicious URL Structure',
        description: `${inspected.defanged} — ${inspected.flags.join('; ')}.`,
        category: 'link_domain',
        weight: urlPoints,
        matchedText: inspected.defanged,
        severity: urlSeverity,
      });

      rawHighlights.push({
        id: `hl-url-${idx}`,
        start: match.start,
        end: match.end,
        text: match.raw,
        signalId: sigId,
        category: 'link_domain',
        severity: urlSeverity,
        reason: inspected.flags.join(' • '),
        weight: urlPoints,
        isUrl: true,
      });
    } else if (inspected.flags.length === 0 && input.channel !== 'url') {
      rawHighlights.push({
        id: `hl-url-safe-${idx}`,
        start: match.start,
        end: match.end,
        text: match.raw,
        signalId: `url-info-${idx}`,
        category: 'link_domain',
        severity: 'low',
        reason: inspected.allowlisted
          ? 'Allowlisted domain verified.'
          : `Inspected domain: ${inspected.registrableDomain}`,
        weight: 0,
        isUrl: true,
      });
    }
  });

  if (/^\s*(?:javascript|data|vbscript):/i.test(rawText)) {
    signals.push({
      id: 'url-dangerous-scheme',
      label: 'Executable / Script URI Scheme',
      description: 'Payload uses an executable URI scheme (javascript:/data:/vbscript:) that can trigger XSS or payload execution.',
      category: 'link_domain',
      weight: Math.round(85 * weights.linkDomain),
      severity: 'critical',
    });
  }

  // B. Sender Domain & Email Header Authentication Inspection
  if (sender) {
    const emailDomainMatch = sender.match(/@([a-z0-9.-]+\.[a-z]{2,})$/i);
    if (emailDomainMatch) {
      const senderDomainInfo = inspectUrl(`https://${emailDomainMatch[1]}`, allowlist);
      if (senderDomainInfo.flags.length > 0 && !senderDomainInfo.allowlisted) {
        const senderPoints = Math.min(
          26,
          Math.round(senderDomainInfo.riskScore * 0.4 * weights.linkDomain)
        );
        signals.push({
          id: 'sender-domain-risk',
          label: 'Suspicious Sender Domain',
          description: `Sender address (${sender}) uses risky domain characteristics: ${senderDomainInfo.flags.join('; ')}.`,
          category: 'link_domain',
          weight: senderPoints,
          matchedText: sender,
          severity: senderPoints >= 16 ? 'high' : 'medium',
        });
      }
    }
  }

  let hasEmailAuthFailures = false;
  if (emailHeaders?.hasHeaders) {
    if (emailHeaders.spf === 'fail' || emailHeaders.spf === 'softfail') {
      hasEmailAuthFailures = true;
      signals.push({
        id: 'hdr-spf-fail',
        label: `SPF ${emailHeaders.spf.toUpperCase()}`,
        description: 'Sender Policy Framework failed—sending server is not authorized for the claimed domain.',
        category: 'link_domain',
        weight: Math.round(18 * weights.linkDomain),
        severity: emailHeaders.spf === 'fail' ? 'high' : 'medium',
      });
    }
    if (emailHeaders.dkim === 'fail') {
      hasEmailAuthFailures = true;
      signals.push({
        id: 'hdr-dkim-fail',
        label: 'DKIM Verification Failed',
        description: 'Cryptographic DKIM signature failed, indicating header tampering or domain spoofing.',
        category: 'link_domain',
        weight: Math.round(18 * weights.linkDomain),
        severity: 'high',
      });
    }
    if (emailHeaders.dmarc === 'fail') {
      hasEmailAuthFailures = true;
      signals.push({
        id: 'hdr-dmarc-fail',
        label: 'DMARC Alignment Failed',
        description: 'Message failed DMARC policy alignment between visible From domain and mail transport.',
        category: 'link_domain',
        weight: Math.round(20 * weights.linkDomain),
        severity: 'critical',
      });
    }
    if (emailHeaders.fromReplyToMismatch) {
      hasEmailAuthFailures = true;
      signals.push({
        id: 'hdr-replyto-mismatch',
        label: 'From vs Reply-To Domain Mismatch',
        description: `Replies route to ${emailHeaders.replyToDomain} instead of ${emailHeaders.fromDomain}.`,
        category: 'urgency_social',
        weight: Math.round(18 * weights.urgencySocial),
        severity: 'high',
      });
    }
    if (emailHeaders.fromReturnPathMismatch) {
      hasEmailAuthFailures = true;
      signals.push({
        id: 'hdr-returnpath-mismatch',
        label: 'Return-Path Spoofing Indicator',
        description: `Envelope Return-Path (${emailHeaders.returnPathDomain}) mismatches visible From (${emailHeaders.fromDomain}).`,
        category: 'link_domain',
        weight: Math.round(14 * weights.linkDomain),
        severity: 'medium',
      });
    }
  }

  // C. Lexical & Structural Rules (and skeleton fallback for homoglyph-obfuscated words)
  const homoglyphs = analyzeHomoglyphs(
    rawText,
    inspectedUrls.filter((u) => u.isPunycode).map((u) => u.hostname)
  );

  for (const rule of LEXICAL_RULES) {
    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    let matchCount = 0;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(rawText)) !== null) {
      matchCount += 1;
      const catMult =
        rule.category === 'urgency_social'
          ? weights.urgencySocial
          : rule.category === 'link_domain'
          ? weights.linkDomain
          : weights.formattingPayload;
      rawHighlights.push({
        id: `hl-${rule.id}-${matchCount}`,
        start: m.index,
        end: m.index + m[0].length,
        text: m[0],
        signalId: rule.id,
        category: rule.category,
        severity: rule.severity,
        reason: rule.description,
        weight: Math.round(rule.weight * catMult),
      });
      if (m.index === regex.lastIndex) regex.lastIndex += 1;
    }

    const subjectMatched = subject ? new RegExp(rule.regex.source, rule.regex.flags).test(subject) : false;
    const skeletonMatched =
      matchCount === 0 && homoglyphs.skeletonText
        ? new RegExp(rule.regex.source, rule.regex.flags).test(homoglyphs.skeletonText)
        : false;

    if (matchCount > 0 || subjectMatched || skeletonMatched) {
      const catMult =
        rule.category === 'urgency_social'
          ? weights.urgencySocial
          : rule.category === 'link_domain'
          ? weights.linkDomain
          : weights.formattingPayload;
      const baseWeight = rule.weight + Math.min(6, Math.max(0, matchCount - 1) * 3);
      signals.push({
        id: rule.id,
        label: skeletonMatched ? `${rule.label} (Homoglyph-Obfuscated)` : rule.label,
        description: rule.description,
        category: rule.category,
        weight: Math.round(baseWeight * catMult),
        matchedText: matchCount > 0 ? undefined : subject,
        severity: rule.severity,
      });
    }
  }

  // D. Custom Detection / Block Rules
  for (const rule of customRules) {
    if (!rule.enabled || !rule.pattern.trim()) continue;

    let matched = false;
    let matchCount = 0;

    if (rule.type === 'keyword') {
      const lowerNeedle = rule.pattern.trim().toLowerCase();
      const idx = rawText.toLowerCase().indexOf(lowerNeedle);
      if (idx >= 0) {
        matched = true;
        matchCount = 1;
        rawHighlights.push({
          id: `hl-custom-${rule.id}`,
          start: idx,
          end: idx + lowerNeedle.length,
          text: rawText.slice(idx, idx + lowerNeedle.length),
          signalId: `custom-${rule.id}`,
          category: 'formatting_payload',
          severity: rule.severity,
          reason: `Custom rule "${rule.name}" matched keyword "${rule.pattern}".`,
          weight: rule.weight,
        });
      } else if (combinedText.toLowerCase().includes(lowerNeedle)) {
        matched = true;
      }
    } else if (rule.type === 'domain') {
      const targetDomain = rule.pattern.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
      if (
        inspectedUrls.some(
          (u) => u.hostname === targetDomain || u.registrableDomain === targetDomain || u.hostname.endsWith(`.${targetDomain}`)
        ) ||
        (sender?.toLowerCase().includes(targetDomain) ?? false)
      ) {
        matched = true;
      }
    } else if (rule.type === 'regex') {
      try {
        const customRegex = new RegExp(rule.pattern, 'gi');
        let m: RegExpExecArray | null;
        while ((m = customRegex.exec(rawText)) !== null) {
          matched = true;
          matchCount += 1;
          rawHighlights.push({
            id: `hl-custom-${rule.id}-${matchCount}`,
            start: m.index,
            end: m.index + m[0].length,
            text: m[0],
            signalId: `custom-${rule.id}`,
            category: 'formatting_payload',
            severity: rule.severity,
            reason: `Custom regex rule "${rule.name}" matched.`,
            weight: rule.weight,
          });
          if (m.index === customRegex.lastIndex) customRegex.lastIndex += 1;
          if (matchCount >= 5) break;
        }
      } catch {
        // Ignore invalid user regex safely
      }
    }

    if (matched) {
      signals.push({
        id: `custom-${rule.id}`,
        label: `Custom Rule: ${rule.name}`,
        description: `Matched user-defined ${rule.type} policy (${rule.pattern}).`,
        category: rule.type === 'domain' ? 'link_domain' : 'formatting_payload',
        weight: rule.weight,
        matchedText: rule.pattern,
        severity: rule.severity,
      });
    }
  }

  // E. Homoglyph / Mixed-Script / Zero-Width / Uppercase Checks
  if (homoglyphs.confusableCount > 0 || homoglyphs.zeroWidthCount > 0) {
    signals.push({
      id: 'pay-obfuscation',
      label: 'Homoglyph / Invisible Character Obfuscation',
      description: `Detected ${homoglyphs.confusableCount} lookalike Unicode confusable(s) and ${homoglyphs.zeroWidthCount} zero-width character(s) (${homoglyphs.scriptsDetected.join(', ')}).`,
      category: 'formatting_payload',
      weight: Math.round(24 * weights.formattingPayload),
      severity: 'high',
    });
  }

  const alphaChars = rawText.replace(/[^a-zA-Z]/g, '');
  const upperChars = rawText.replace(/[^A-Z]/g, '');
  if (alphaChars.length >= 24 && upperChars.length / alphaChars.length > 0.45) {
    signals.push({
      id: 'pay-uppercase-ratio',
      label: 'High Uppercase Ratio',
      description: `${Math.round((upperChars.length / alphaChars.length) * 100)}% uppercase characters detected, typical of urgency/spam lures.`,
      category: 'formatting_payload',
      weight: Math.round(8 * weights.formattingPayload),
      severity: 'low',
    });
  }

  // F. Naive Bayes + TF-IDF Statistical Evaluation
  const statistical = classifier.classify(combinedText);
  const weightedNbPoints = Math.round(statistical.nbContributionPoints * weights.naiveBayes);
  if (weightedNbPoints > 0) {
    signals.push({
      id: 'nb-statistical',
      label: 'Naive Bayes + TF-IDF Spam Pattern',
      description: `Statistical classifier estimates ${(statistical.spamProbability * 100).toFixed(1)}% spam similarity${
        statistical.topSpamTokens.length > 0
          ? ` (tokens: ${statistical.topSpamTokens
              .slice(0, 4)
              .map((t) => t.token)
              .join(', ')})`
          : ''
      }.`,
      category: 'statistical_nb',
      weight: weightedNbPoints,
      severity: statistical.spamProbability >= 0.85 ? 'high' : statistical.spamProbability >= 0.65 ? 'medium' : 'low',
    });
  }

  // G. Allowlist Rules Evaluation
  const allowlistMatches: AllowlistMatch[] = [];
  const lowerCombined = combinedText.toLowerCase();
  const lowerSender = sender?.toLowerCase() ?? '';

  for (const rule of allowlist) {
    if (!rule.enabled) continue;
    const val = rule.value.trim().toLowerCase();
    if (!val) continue;

    let matched = false;
    let reduction = 0;

    if (rule.type === 'domain') {
      const cleanDomain = val.replace(/^https?:\/\//, '').split('/')[0];
      const urlMatched = inspectedUrls.some((u) => u.allowlisted);
      const senderMatched = lowerSender.endsWith(`@${cleanDomain}`) || lowerSender.includes(cleanDomain);
      if (urlMatched || senderMatched) {
        matched = true;
        reduction = 28;
      }
    } else if (rule.type === 'sender') {
      if (lowerSender && (lowerSender === val || lowerSender.includes(val))) {
        matched = true;
        reduction = 26;
      }
    } else if (rule.type === 'keyword') {
      if (lowerCombined.includes(val)) {
        matched = true;
        reduction = 18;
      }
    }

    if (matched) {
      allowlistMatches.push({
        ruleId: rule.id,
        type: rule.type,
        value: rule.value,
        reduction,
      });
      signals.push({
        id: `allowlist-${rule.id}`,
        label: `Allowlist Matched (${rule.type})`,
        description: `Trusted ${rule.type} rule "${rule.value}" lowered false-positive risk by -${reduction} pts.`,
        category: 'link_domain',
        weight: -reduction,
        matchedText: rule.value,
        severity: 'safe',
      });
    }
  }

  // H. Aggregate Scores
  const categorySums: Record<Exclude<SignalCategory, 'statistical_nb'>, { points: number; count: number }> = {
    urgency_social: { points: 0, count: 0 },
    link_domain: { points: 0, count: 0 },
    formatting_payload: { points: 0, count: 0 },
  };

  let rawTotalPoints = 0;
  for (const sig of signals) {
    rawTotalPoints += sig.weight;
    if (sig.category !== 'statistical_nb' && sig.weight > 0) {
      categorySums[sig.category].points += sig.weight;
      categorySums[sig.category].count += 1;
    }
  }

  const hasHighUrlRisk = inspectedUrls.some((u) => !u.allowlisted && u.riskScore >= 35);
  const hasSocialOrCredential =
    categorySums.urgency_social.points >= 16 || categorySums.formatting_payload.points >= 18;
  if (hasHighUrlRisk && hasSocialOrCredential) {
    rawTotalPoints += 10;
  }

  if ((input.channel === 'url' || input.channel === 'qr') && inspectedUrls.length > 0 && !inspectedUrls[0].allowlisted) {
    rawTotalPoints = Math.max(rawTotalPoints, Math.round(inspectedUrls[0].riskScore * weights.linkDomain));
  }

  const riskScore = clamp(Math.round(rawTotalPoints), 0, 100);
  const verdict = verdictFromScore(riskScore);

  const positiveSignals = signals.filter((s) => s.weight > 0).length;
  const nbAgreesWithVerdict =
    (riskScore >= 50 && statistical.spamProbability >= 0.6) ||
    (riskScore < 30 && statistical.spamProbability <= 0.55);

  let confidence = 68 + Math.min(20, positiveSignals * 4) + (nbAgreesWithVerdict ? 9 : -6);
  if (riskScore <= 10 && positiveSignals === 0) {
    confidence = Math.max(84, Math.round((1 - statistical.spamProbability) * 100));
  }
  if (allowlistMatches.length > 0 && riskScore < 25) {
    confidence = Math.max(confidence, 88);
  }
  confidence = clamp(Math.round(confidence), 52, 99);

  const categoryBreakdown: CategoryScore[] = [
    {
      category: 'urgency_social',
      label: 'Urgency & Social Engineering',
      score: clamp(Math.round((categorySums.urgency_social.points / 48) * 100), 0, 100),
      rawPoints: categorySums.urgency_social.points,
      signalCount: categorySums.urgency_social.count,
    },
    {
      category: 'link_domain',
      label: 'Link & Domain Anomalies',
      score: clamp(Math.round((categorySums.link_domain.points / 48) * 100), 0, 100),
      rawPoints: categorySums.link_domain.points,
      signalCount: categorySums.link_domain.count,
    },
    {
      category: 'formatting_payload',
      label: 'Formatting & Payload Patterns',
      score: clamp(Math.round((categorySums.formatting_payload.points / 42) * 100), 0, 100),
      rawPoints: categorySums.formatting_payload.points,
      signalCount: categorySums.formatting_payload.count,
    },
  ];

  const highlights = resolveOverlappingHighlights(rawHighlights);
  const recommendations = buildRecommendations(
    verdict,
    inspectedUrls,
    signals,
    allowlistMatches,
    hasEmailAuthFailures
  );

  const topPositive = [...signals]
    .filter((s) => s.weight > 0)
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 2)
    .map((s) => s.label);

  const summary =
    verdict === 'CLEAN'
      ? allowlistMatches.length > 0
        ? `Cleared with allowlist match (${allowlistMatches.map((m) => m.value).join(', ')}).`
        : 'No significant phishing, smishing, or domain risk patterns detected.'
      : topPositive.length > 0
      ? `Primary drivers: ${topPositive.join(' + ')}.`
      : 'Elevated statistical spam probability detected.';

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    channel: input.channel,
    rawText,
    sender,
    subject,
    riskScore,
    verdict,
    confidence,
    signals: signals.sort((a, b) => b.weight - a.weight),
    highlights,
    urls: inspectedUrls,
    homoglyphs,
    emailHeaders,
    categoryBreakdown,
    statistical: {
      ...statistical,
      nbContributionPoints: weightedNbPoints,
    },
    allowlistMatches,
    recommendations,
    summary,
  };
}

export function inferChannelForBatchLine(line: string): SingleScanChannel {
  const trimmed = line.trim();
  if (/^(?:https?|hxxps?):\/\/\S+$/i.test(trimmed)) {
    return 'url';
  }
  return 'sms';
}
