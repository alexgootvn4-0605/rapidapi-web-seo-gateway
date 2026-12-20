const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, OPTIONS',
  'access-control-allow-headers': 'Content-Type, Authorization, X-RapidAPI-Proxy-Secret, X-Zyla-Secret',
};

const MAX_BODY_BYTES = 512 * 1024;
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_RE = /^[0-9a-f:]+$/i;

function jsonResponse(body, status = 200, cacheControl = 'public, max-age=180') {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      'cache-control': status === 200 ? cacheControl : 'no-store',
    },
  });
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

export function isAuthorized(request, env = {}) {
  const zylaExpected = env.ZYLA_SECRET || env.API_GATEWAY_SECRET || '';
  const rapidExpected = env.RAPIDAPI_PROXY_SECRET || zylaExpected;
  if (!zylaExpected && !rapidExpected) {
    return env.PUBLIC_DEMO_MODE === 'true';
  }
  const rapidHeader = request.headers.get('X-RapidAPI-Proxy-Secret') || '';
  const zylaHeader = request.headers.get('X-Zyla-Secret') || '';
  const auth = request.headers.get('Authorization') || '';
  const bearer = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';

  if (rapidHeader && rapidExpected && timingSafeEqualStr(rapidHeader, rapidExpected)) return true;
  if (zylaHeader && zylaExpected && timingSafeEqualStr(zylaHeader, zylaExpected)) return true;
  if (bearer && zylaExpected && timingSafeEqualStr(bearer, zylaExpected)) return true;
  return false;
}

export function isBlockedIp(ip) {
  const v4 = ip.match(IPV4_RE);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if ([a, b, Number(v4[3]), Number(v4[4])].some((n) => n > 255)) return true;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  const low = ip.toLowerCase();
  if (low === '::1' || low === '::' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80')) {
    return true;
  }
  return false;
}

export function validatePublicUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, error: 'Invalid URL' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, error: 'Only http and https URLs are allowed' };
  }
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return { ok: false, error: 'Private or local hostnames are blocked' };
  }
  if ((IPV4_RE.test(host) || host.includes(':')) && isBlockedIp(host)) {
    return { ok: false, error: 'Private or loopback IP addresses are blocked' };
  }
  return { ok: true, url: u.toString(), hostname: host };
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 10000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readCappedText(res, maxBytes = MAX_BODY_BYTES) {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let total = 0;
  while (total < maxBytes) {
    const { done, value } = await reader.read();
    if (done) break;
    const take = Math.min(value.byteLength, maxBytes - total);
    chunks.push(value.subarray(0, take));
    total += take;
    if (total >= maxBytes) break;
  }
  try {
    await reader.cancel();
  } catch {
    // ignore cancel error
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

async function queryDoh(name, type, fetchImpl) {
  try {
    const r = await fetchWithTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
      { headers: { accept: 'application/dns-json' } },
      8000
    );
    if (fetchImpl && fetchImpl !== fetch) {
      // handled below via caller
    }
    if (!r.ok) return [];
    const data = await r.json();
    return (data.Answer || []).map((a) => String(a.data || '').replace(/^"|"$/g, ''));
  } catch {
    return [];
  }
}

async function queryDohWith(fetchFn, name, type) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const r = await fetchFn(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
      { headers: { accept: 'application/dns-json' }, signal: ctrl.signal }
    );
    if (!r.ok) return [];
    const data = await r.json();
    return (data.Answer || []).map((a) => String(a.data || '').replace(/^"|"$/g, ''));
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

async function handleDnsWhoisAudit(url, fetchFn) {
  const domain = (url.searchParams.get('domain') || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (!domain || !DOMAIN_RE.test(domain)) {
    return jsonResponse({ error: 'Missing or invalid query parameter: domain' }, 400);
  }
  const [A, AAAA, MX, TXT, NS, DMARC] = await Promise.all([
    queryDohWith(fetchFn, domain, 'A'),
    queryDohWith(fetchFn, domain, 'AAAA'),
    queryDohWith(fetchFn, domain, 'MX'),
    queryDohWith(fetchFn, domain, 'TXT'),
    queryDohWith(fetchFn, domain, 'NS'),
    queryDohWith(fetchFn, `_dmarc.${domain}`, 'TXT'),
  ]);

  let rdap = null;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const rr = await fetchFn(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
        headers: { accept: 'application/rdap+json, application/json', 'user-agent': 'DevIntelWebSeoGateway/1.0' },
        signal: ctrl.signal,
      });
      if (rr.ok) {
        const j = await rr.json();
        const events = {};
        for (const ev of j.events || []) events[ev.eventAction] = ev.eventDate;
        rdap = {
          handle: j.handle || null,
          status: j.status || [],
          events,
          nameservers: (j.nameservers || []).map((n) => n.ldhName).filter(Boolean),
        };
      }
    } finally {
      clearTimeout(timer);
    }
  } catch {
    rdap = null;
  }

  const spfRecord = TXT.find((t) => /^v=spf1\b/i.test(t)) || null;
  const dmarcRecord = DMARC.find((t) => /^v=DMARC1\b/i.test(t)) || null;

  return jsonResponse({
    domain,
    dns: { A, AAAA, MX, TXT, NS, DMARC },
    emailSecurity: {
      hasMx: MX.length > 0,
      hasSpf: Boolean(spfRecord),
      spfRecord,
      hasDmarc: Boolean(dmarcRecord),
      dmarcRecord,
    },
    whoisRdap: rdap,
  });
}

async function handleSslSubdomains(url, fetchFn) {
  const domain = (url.searchParams.get('domain') || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (!domain || !DOMAIN_RE.test(domain)) {
    return jsonResponse({ error: 'Missing or invalid query parameter: domain' }, 400);
  }
  const limit = Math.max(1, Math.min(200, Number(url.searchParams.get('limit') || 50) || 50));

  const subSet = new Set();
  const issuerSet = new Set();
  let source = 'crt.sh';

  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);
    try {
      const r = await fetchFn(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
        headers: { 'user-agent': 'DevIntelWebSeoGateway/1.0' },
        signal: ctrl.signal,
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const rows = await r.json();
      for (const row of Array.isArray(rows) ? rows : []) {
        if (row.issuer_name) issuerSet.add(String(row.issuer_name));
        for (const name of String(row.name_value || '').split('\n')) {
          const clean = name.trim().toLowerCase().replace(/^\*\./, '');
          if (clean && (clean === domain || clean.endsWith(`.${domain}`))) subSet.add(clean);
        }
      }
    } finally {
      clearTimeout(timer);
    }
  } catch {
    source = 'hackertarget';
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      try {
        const r = await fetchFn(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
          headers: { 'user-agent': 'Mozilla/5.0 (compatible; DevIntelWebSeoGateway/1.0)' },
          signal: ctrl.signal,
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const text = await r.text();
        if (/error|api count exceeded/i.test(text)) throw new Error(text.slice(0, 80));
        for (const line of text.split('\n')) {
          const host = line.split(',')[0]?.trim().toLowerCase();
          if (host && (host === domain || host.endsWith(`.${domain}`))) subSet.add(host);
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      source = 'certspotter';
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 10000);
        try {
          const r = await fetchFn(
            `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`,
            { headers: { 'user-agent': 'Mozilla/5.0 (compatible; DevIntelWebSeoGateway/1.0)' }, signal: ctrl.signal }
          );
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          const rows = await r.json();
          for (const row of Array.isArray(rows) ? rows : []) {
            if (row.issuer?.friendly_name || row.issuer?.name) issuerSet.add(String(row.issuer.friendly_name || row.issuer.name));
            for (const dnsName of row.dns_names || []) {
              const clean = String(dnsName).trim().toLowerCase().replace(/^\*\./, '');
              if (clean && (clean === domain || clean.endsWith(`.${domain}`))) subSet.add(clean);
            }
          }
        } finally {
          clearTimeout(timer);
        }
      } catch {
        return jsonResponse({ error: 'Certificate transparency upstream temporarily unavailable', domain }, 502);
      }
    }
  }

  const subdomains = [...subSet].sort().slice(0, limit);
  return jsonResponse({
    domain,
    source,
    totalDiscovered: subSet.size,
    count: subdomains.length,
    issuers: [...issuerSet].slice(0, 15),
    subdomains,
  });
}

function decodeEntities(s) {
  return String(s || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&#x27;/g, "'")
    .trim();
}

function parseMetaTags(html) {
  const meta = {};
  const og = {};
  const twitter = {};
  for (const m of html.matchAll(/<meta\s+([^>]+)>/gi)) {
    const attrs = m[1];
    const nameMatch = attrs.match(/(?:name|property)\s*=\s*["']([^"']+)["']/i);
    const contentMatch = attrs.match(/content\s*=\s*["']([^"']*)["']/i);
    if (!nameMatch || !contentMatch) continue;
    const key = nameMatch[1].toLowerCase();
    const val = decodeEntities(contentMatch[1]);
    if (key.startsWith('og:')) og[key.slice(3)] = val;
    else if (key.startsWith('twitter:')) twitter[key.slice(8)] = val;
    else meta[key] = val;
  }
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const canonicalMatch = html.match(/<link[^>]+rel\s*=\s*["']canonical["'][^>]+href\s*=\s*["']([^"']+)["']/i)
    || html.match(/<link[^>]+href\s*=\s*["']([^"']+)["'][^>]+rel\s*=\s*["']canonical["']/i);
  const h1 = [...html.matchAll(/<h1[^>]*>([\s\S]*?)<\/h1>/gi)].map((m) => decodeEntities(m[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '))).filter(Boolean).slice(0, 10);
  const h2 = [...html.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>/gi)].map((m) => decodeEntities(m[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '))).filter(Boolean).slice(0, 20);
  const jsonLd = [];
  for (const m of html.matchAll(/<script[^>]+type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      jsonLd.push(JSON.parse(m[1].trim()));
    } catch {
      // ignore malformed json-ld
    }
  }
  return {
    title: titleMatch ? decodeEntities(titleMatch[1].replace(/\s+/g, ' ')) : null,
    description: meta.description || og.description || null,
    canonical: canonicalMatch ? canonicalMatch[1] : null,
    robots: meta.robots || null,
    openGraph: og,
    twitter,
    headings: { h1, h2 },
    jsonLd: jsonLd.slice(0, 5),
  };
}

function auditSecurityHeaders(headers) {
  const hsts = headers.get('strict-transport-security');
  const csp = headers.get('content-security-policy');
  const xfo = headers.get('x-frame-options');
  const xcto = headers.get('x-content-type-options');
  const rp = headers.get('referrer-policy');
  const pp = headers.get('permissions-policy');
  const checks = {
    'strict-transport-security': hsts,
    'content-security-policy': csp,
    'x-frame-options': xfo,
    'x-content-type-options': xcto,
    'referrer-policy': rp,
    'permissions-policy': pp,
  };
  const present = Object.values(checks).filter(Boolean).length;
  return {
    score: `${present}/6`,
    headers: checks,
  };
}

async function handleMetaSeoExtract(url, fetchFn) {
  const raw = (url.searchParams.get('url') || '').trim();
  const check = validatePublicUrl(raw);
  if (!check.ok) return jsonResponse({ error: check.error }, 400);

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const r = await fetchFn(check.url, {
      redirect: 'follow',
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; DevIntelSeoBot/1.0)', accept: 'text/html,*/*' },
      signal: ctrl.signal,
    });
    const html = await readCappedText(r);
    return jsonResponse({
      url: check.url,
      finalUrl: r.url || check.url,
      status: r.status,
      seo: parseMetaTags(html),
      securityHeaders: auditSecurityHeaders(r.headers),
    });
  } catch (err) {
    return jsonResponse({ error: `Fetch failed: ${String(err.message || err)}` }, 502);
  } finally {
    clearTimeout(timer);
  }
}

const TECH_RULES = [
  { name: 'Cloudflare', category: 'CDN/Edge', test: (h, html) => Boolean(h.get('cf-ray') || /cloudflare/i.test(h.get('server') || '')) ? 'header:cf-ray/server' : null },
  { name: 'Vercel', category: 'Hosting', test: (h) => Boolean(h.get('x-vercel-id') || /vercel/i.test(h.get('server') || '')) ? 'header:x-vercel-id/server' : null },
  { name: 'Netlify', category: 'Hosting', test: (h) => Boolean(h.get('x-nf-request-id') || /netlify/i.test(h.get('server') || '')) ? 'header:x-nf-request-id/server' : null },
  { name: 'AWS CloudFront', category: 'CDN/Edge', test: (h) => Boolean(h.get('x-amz-cf-id') || /cloudfront/i.test(h.get('via') || '')) ? 'header:x-amz-cf-id/via' : null },
  { name: 'Fastly', category: 'CDN/Edge', test: (h) => Boolean(h.get('x-fastly-request-id') || /fastly/i.test(h.get('via') || '')) ? 'header:x-fastly-request-id/via' : null },
  { name: 'Next.js', category: 'Framework', test: (h, html) => /next\.js/i.test(h.get('x-powered-by') || '') ? 'header:x-powered-by' : (html.includes('__NEXT_DATA__') || html.includes('/_next/static/')) ? 'html:__NEXT_DATA__/_next' : null },
  { name: 'Nuxt', category: 'Framework', test: (_h, html) => (html.includes('__NUXT__') || html.includes('/_nuxt/')) ? 'html:__NUXT__/_nuxt' : null },
  { name: 'React', category: 'Frontend', test: (_h, html) => (/data-reactroot|react-dom|__react/i.test(html)) ? 'html:react-marker' : null },
  { name: 'Vue.js', category: 'Frontend', test: (_h, html) => (/data-v-[a-f0-9]{6,}|__vue/i.test(html)) ? 'html:vue-marker' : null },
  { name: 'Angular', category: 'Frontend', test: (_h, html) => (/ng-version=|ng-app=/i.test(html)) ? 'html:ng-version' : null },
  { name: 'Svelte', category: 'Frontend', test: (_h, html) => (/svelte-[a-z0-9]+|__sveltekit/i.test(html)) ? 'html:svelte-marker' : null },
  { name: 'WordPress', category: 'CMS', test: (_h, html) => (/wp-content\/|wp-includes\/|generator"[^>]+WordPress/i.test(html)) ? 'html:wp-content' : null },
  { name: 'Shopify', category: 'Ecommerce', test: (h, html) => (Boolean(h.get('x-shopid')) || /cdn\.shopify\.com|Shopify\.theme/i.test(html)) ? 'signature:shopify' : null },
  { name: 'Webflow', category: 'CMS', test: (_h, html) => (/data-wf-site|assets\.website-files\.com/i.test(html)) ? 'html:data-wf-site' : null },
  { name: 'Tailwind CSS', category: 'CSS', test: (_h, html) => (/cdn\.tailwindcss\.com|tailwind/i.test(html)) ? 'html:tailwind' : null },
  { name: 'Stripe', category: 'Payments', test: (_h, html) => (/js\.stripe\.com/i.test(html)) ? 'html:js.stripe.com' : null },
  { name: 'HubSpot', category: 'Marketing', test: (_h, html) => (/js\.hs-scripts\.com|hsforms\.net/i.test(html)) ? 'html:hubspot' : null },
  { name: 'Google Tag Manager / GA', category: 'Analytics', test: (_h, html) => (/googletagmanager\.com|google-analytics\.com|gtag\(/i.test(html)) ? 'html:gtag/gtm' : null },
  { name: 'Intercom', category: 'Support', test: (_h, html) => (/widget\.intercom\.io/i.test(html)) ? 'html:intercom' : null },
  { name: 'Sentry', category: 'Observability', test: (_h, html) => (/browser\.sentry-cdn\.com|ingest\.sentry\.io/i.test(html)) ? 'html:sentry' : null },
];

export function detectTechFromResponse(headers, html) {
  const detected = [];
  for (const rule of TECH_RULES) {
    const evidence = rule.test(headers, html);
    if (evidence) detected.push({ name: rule.name, category: rule.category, evidence });
  }
  return detected;
}

async function handleTechStackDetect(url, fetchFn) {
  const raw = (url.searchParams.get('url') || '').trim();
  const check = validatePublicUrl(raw);
  if (!check.ok) return jsonResponse({ error: check.error }, 400);

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const r = await fetchFn(check.url, {
      redirect: 'follow',
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; DevIntelTechBot/1.0)', accept: 'text/html,*/*' },
      signal: ctrl.signal,
    });
    const html = await readCappedText(r);
    const technologies = detectTechFromResponse(r.headers, html);
    return jsonResponse({
      url: check.url,
      finalUrl: r.url || check.url,
      status: r.status,
      server: r.headers.get('server') || null,
      poweredBy: r.headers.get('x-powered-by') || null,
      count: technologies.length,
      technologies,
    });
  } catch (err) {
    return jsonResponse({ error: `Fetch failed: ${String(err.message || err)}` }, 502);
  } finally {
    clearTimeout(timer);
  }
}

async function handleIpAsnIntel(url, fetchFn) {
  const ip = (url.searchParams.get('ip') || '').trim();
  if (!ip || !(IPV4_RE.test(ip) || (ip.includes(':') && IPV6_RE.test(ip)))) {
    return jsonResponse({ error: 'Missing or invalid query parameter: ip' }, 400);
  }
  if (isBlockedIp(ip)) {
    return jsonResponse({ error: 'Private or loopback IP addresses are blocked' }, 400);
  }

  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const r = await fetchFn(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, {
        headers: { accept: 'application/json', 'user-agent': 'Mozilla/5.0 (compatible; DevIntelWebSeoGateway/1.0)' },
        signal: ctrl.signal,
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const orgStr = String(j.org || '');
      const asnMatch = orgStr.match(/^(AS\d+)\s*(.*)$/);
      return jsonResponse({
        ip: j.ip || ip,
        source: 'ipinfo.io',
        asn: asnMatch ? asnMatch[1] : null,
        organization: asnMatch ? asnMatch[2] : (orgStr || null),
        hostname: j.hostname || null,
        city: j.city || null,
        region: j.region || null,
        country: j.country || null,
        loc: j.loc || null,
        timezone: j.timezone || null,
      });
    } finally {
      clearTimeout(timer);
    }
  } catch {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      try {
        const r = await fetchFn(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
          headers: { accept: 'application/rdap+json, application/json', 'user-agent': 'Mozilla/5.0 (compatible; DevIntelWebSeoGateway/1.0)' },
          signal: ctrl.signal,
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const j = await r.json();
        const orgEntity = (j.entities || []).find((e) => Array.isArray(e.roles) && e.roles.includes('registrant')) || (j.entities || [])[0];
        const orgName = orgEntity?.vcardArray?.[1]?.find((v) => v[0] === 'fn')?.[3] || j.name || null;
        return jsonResponse({
          ip,
          source: 'rdap.org',
          handle: j.handle || null,
          name: j.name || null,
          organization: orgName,
          country: j.country || null,
          cidr: j.cidr0_cidrs || null,
          startAddress: j.startAddress || null,
          endAddress: j.endAddress || null,
          ipVersion: j.ipVersion || null,
        });
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return jsonResponse({ error: 'IP intelligence upstream unavailable', ip }, 502);
    }
  }
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  const url = new URL(request.url);

  if (url.pathname === '/health' || url.pathname === '/') {
    return jsonResponse({
      ok: true,
      service: 'dev-intel-web-seo-gateway',
      endpoints: [
        '/v1/dns-whois-audit',
        '/v1/ssl-subdomains',
        '/v1/meta-seo-extract',
        '/v1/tech-stack-detect',
        '/v1/ip-asn-intel',
      ],
    });
  }

  if (!isAuthorized(request, env)) {
    return jsonResponse({ error: 'Unauthorized' }, 401);
  }

  if (request.method !== 'GET') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  switch (url.pathname) {
    case '/v1/dns-whois-audit':
      return handleDnsWhoisAudit(url, fetchFn);
    case '/v1/ssl-subdomains':
      return handleSslSubdomains(url, fetchFn);
    case '/v1/meta-seo-extract':
      return handleMetaSeoExtract(url, fetchFn);
    case '/v1/tech-stack-detect':
      return handleTechStackDetect(url, fetchFn);
    case '/v1/ip-asn-intel':
      return handleIpAsnIntel(url, fetchFn);
    default:
      return jsonResponse({ error: 'Not found' }, 404);
  }
}

export default {
  fetch: (request, env) => handleRequest(request, env, fetch),
};
