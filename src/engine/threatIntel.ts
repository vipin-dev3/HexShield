import { DomainEnrichmentResult, ThreatIntelConfig } from '../types/threat';

export const DEFAULT_THREAT_INTEL_CONFIG: ThreatIntelConfig = {
  enableRdap: true,
  enableDoh: true,
  safeBrowsingApiKey: '',
  virusTotalApiKey: '',
  urlhausAuthKey: '',
};

async function fetchJsonWithTimeout(url: string, init?: RequestInit, timeoutMs = 6000): Promise<unknown> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    return await res.json();
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export async function enrichDomainIntel(
  domain: string,
  rawUrl: string,
  config: ThreatIntelConfig
): Promise<DomainEnrichmentResult> {
  const result: DomainEnrichmentResult = {
    domain,
    status: 'done',
    checkedAt: new Date().toISOString(),
    errors: [],
  };

  if (!domain || /^\d{1,3}(\.\d{1,3}){3}$/.test(domain)) {
    result.errors.push('RDAP/DNS domain age enrichment applies to hostnames, not raw IP literals.');
    return result;
  }

  const tasks: Promise<void>[] = [];

  // 1. RDAP Registration & Domain Age
  if (config.enableRdap) {
    tasks.push(
      (async () => {
        try {
          const data = (await fetchJsonWithTimeout(
            `https://rdap.org/domain/${encodeURIComponent(domain)}`
          )) as {
            events?: Array<{ eventAction?: string; eventDate?: string }>;
            entities?: Array<{ vcardArray?: unknown[] }>;
          };

          const regEvent = data.events?.find((e) => e.eventAction === 'registration');
          if (regEvent?.eventDate) {
            result.registrationDate = regEvent.eventDate;
            const regMs = new Date(regEvent.eventDate).getTime();
            if (!Number.isNaN(regMs)) {
              const ageDays = Math.max(0, Math.floor((Date.now() - regMs) / 86400000));
              result.ageDays = ageDays;
              result.isNewlyRegistered = ageDays < 45;
            }
          }

          // Extract registrar name if available in vCard
          const registrarEntity = data.entities?.[0];
          const vcard = registrarEntity?.vcardArray?.[1];
          if (Array.isArray(vcard)) {
            const fnRow = vcard.find((row) => Array.isArray(row) && row[0] === 'fn');
            if (Array.isArray(fnRow) && typeof fnRow[3] === 'string') {
              result.registrar = fnRow[3];
            }
          }
        } catch (err) {
          result.errors.push(`RDAP: ${err instanceof Error ? err.message : 'Lookup failed'}`);
        }
      })()
    );
  }

  // 2. Google DNS-over-HTTPS (A, MX, TXT/SPF)
  if (config.enableDoh) {
    tasks.push(
      (async () => {
        try {
          const [aRes, mxRes, txtRes] = await Promise.all([
            fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`) as Promise<{
              Answer?: Array<{ data: string }>;
            }>,
            fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=MX`) as Promise<{
              Answer?: Array<{ data: string }>;
            }>,
            fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`) as Promise<{
              Answer?: Array<{ data: string }>;
            }>,
          ]);

          result.aRecords = (aRes.Answer ?? []).map((a) => a.data).slice(0, 4);
          result.mxRecords = (mxRes.Answer ?? []).map((m) => m.data).slice(0, 4);
          result.hasSpf = (txtRes.Answer ?? []).some((t) => /v=spf1/i.test(t.data));
        } catch (err) {
          result.errors.push(`DNS-over-HTTPS: ${err instanceof Error ? err.message : 'Lookup failed'}`);
        }
      })()
    );
  }

  // 3. Optional Google Safe Browsing v4
  if (config.safeBrowsingApiKey.trim()) {
    tasks.push(
      (async () => {
        try {
          const body = {
            client: { clientId: 'hexshield', clientVersion: '1.0.0' },
            threatInfo: {
              threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url: rawUrl.startsWith('http') ? rawUrl : `https://${domain}` }],
            },
          };
          const data = (await fetchJsonWithTimeout(
            `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(
              config.safeBrowsingApiKey.trim()
            )}`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body),
            }
          )) as { matches?: Array<{ threatType: string }> };

          if (data.matches && data.matches.length > 0) {
            result.safeBrowsingMatch = data.matches.map((m) => m.threatType).join(', ');
          } else {
            result.safeBrowsingMatch = 'No threat match';
          }
        } catch (err) {
          result.errors.push(
            `Safe Browsing: ${err instanceof Error ? err.message : 'Request failed'}`
          );
        }
      })()
    );
  }

  // 4. Optional VirusTotal v3
  if (config.virusTotalApiKey.trim()) {
    tasks.push(
      (async () => {
        try {
          const data = (await fetchJsonWithTimeout(
            `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`,
            {
              headers: { 'x-apikey': config.virusTotalApiKey.trim() },
            }
          )) as {
            data?: { attributes?: { last_analysis_stats?: { malicious?: number } } };
          };
          result.vtMaliciousCount = data.data?.attributes?.last_analysis_stats?.malicious ?? 0;
        } catch (err) {
          result.errors.push(
            `VirusTotal (may require CORS proxy in browser): ${
              err instanceof Error ? err.message : 'Request failed'
            }`
          );
        }
      })()
    );
  }

  // 5. Optional URLhaus Host Check
  if (config.urlhausAuthKey.trim()) {
    tasks.push(
      (async () => {
        try {
          const form = new URLSearchParams();
          form.set('host', domain);
          const data = (await fetchJsonWithTimeout('https://urlhaus-api.abuse.ch/v1/host/', {
            method: 'POST',
            headers: { 'Auth-Key': config.urlhausAuthKey.trim() },
            body: form,
          })) as { query_status?: string; url_count?: number };

          if (data.query_status === 'ok') {
            result.urlhausThreat = `${data.url_count ?? 1} malicious URL(s) logged`;
          } else {
            result.urlhausThreat = data.query_status ?? 'Not listed';
          }
        } catch (err) {
          result.errors.push(`URLhaus: ${err instanceof Error ? err.message : 'Request failed'}`);
        }
      })()
    );
  }

  await Promise.all(tasks);
  if (tasks.length === 0) {
    result.errors.push('No live threat-intel connectors are enabled.');
  }
  return result;
}
