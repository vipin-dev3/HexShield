import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_THREAT_INTEL_CONFIG, enrichDomainIntel } from './threatIntel';

describe('Threat-Intel Enrichment Service', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('skips RDAP/DNS lookups for raw IPv4 literals', async () => {
    const res = await enrichDomainIntel('198.51.100.42', 'http://198.51.100.42/login', DEFAULT_THREAT_INTEL_CONFIG);
    expect(res.status).toBe('done');
    expect(res.errors[0]).toContain('not raw IP literals');
  });

  it('enriches domain age via RDAP, DNS-over-HTTPS, and optional BYOK connectors', async () => {
    const recentIso = new Date(Date.now() - 5 * 86400000).toISOString();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('rdap.org')) {
        return new Response(
          JSON.stringify({
            events: [{ eventAction: 'registration', eventDate: recentIso }],
            entities: [{ vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]] }],
          }),
          { status: 200 }
        );
      }
      if (url.includes('dns.google') && url.includes('type=A')) {
        return new Response(JSON.stringify({ Answer: [{ data: '203.0.113.10' }] }), { status: 200 });
      }
      if (url.includes('dns.google') && url.includes('type=MX')) {
        return new Response(JSON.stringify({ Answer: [{ data: '10 mx.example.xyz.' }] }), { status: 200 });
      }
      if (url.includes('dns.google') && url.includes('type=TXT')) {
        return new Response(JSON.stringify({ Answer: [{ data: '"v=spf1 -all"' }] }), { status: 200 });
      }
      if (url.includes('safebrowsing.googleapis.com')) {
        return new Response(
          JSON.stringify({ matches: [{ threatType: 'SOCIAL_ENGINEERING' }] }),
          { status: 200 }
        );
      }
      if (url.includes('virustotal.com')) {
        return new Response(
          JSON.stringify({ data: { attributes: { last_analysis_stats: { malicious: 4 } } } }),
          { status: 200 }
        );
      }
      if (url.includes('urlhaus-api.abuse.ch')) {
        return new Response(JSON.stringify({ query_status: 'ok', url_count: 2 }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    });

    vi.stubGlobal('fetch', fetchMock);

    const res = await enrichDomainIntel('evil-login.xyz', 'https://evil-login.xyz/auth', {
      enableRdap: true,
      enableDoh: true,
      safeBrowsingApiKey: 'sb-test',
      virusTotalApiKey: 'vt-test',
      urlhausAuthKey: 'uh-test',
    });

    expect(res.isNewlyRegistered).toBe(true);
    expect(res.ageDays).toBeLessThan(45);
    expect(res.registrar).toBe('Example Registrar');
    expect(res.aRecords).toEqual(['203.0.113.10']);
    expect(res.hasSpf).toBe(true);
    expect(res.safeBrowsingMatch).toBe('SOCIAL_ENGINEERING');
    expect(res.vtMaliciousCount).toBe(4);
    expect(res.urlhausThreat).toContain('2 malicious URL');
    expect(res.errors).toEqual([]);
  });

  it('reports when no connectors are enabled', async () => {
    const res = await enrichDomainIntel('example.com', 'https://example.com', {
      enableRdap: false,
      enableDoh: false,
      safeBrowsingApiKey: '',
      virusTotalApiKey: '',
      urlhausAuthKey: '',
    });
    expect(res.errors).toContain('No live threat-intel connectors are enabled.');
  });
});
