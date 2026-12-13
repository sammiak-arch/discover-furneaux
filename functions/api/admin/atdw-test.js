// Preview-only ATDW connectivity test. Requires Cloudflare Access JWT verification.
// Secrets / variables: ATDW_API_KEY, ACCESS_TEAM_DOMAIN, ACCESS_AUD (same as working Admin).
function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}
function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const bytes = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '='));
  return Uint8Array.from(bytes, c => c.charCodeAt(0));
}
async function verifyAccess(request, env) {
  const domain = (env.ACCESS_TEAM_DOMAIN || '').trim().replace(/^https?:\/\//, '').replace(/\/$/, '');
  const aud = (env.ACCESS_AUD || '').trim();
  if (!domain || !aud || !/^[a-z0-9-]+\.cloudflareaccess\.com$/i.test(domain)) throw Error('Access verifier not configured');
  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  let header, payload;
  try { header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0]))); payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1]))); } catch { return false; }
  if (header.alg !== 'RS256' || !header.kid || payload.iss !== `https://${domain}` || !Array.isArray(payload.aud) || !payload.aud.includes(aud)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= now || typeof payload.nbf === 'number' && payload.nbf > now) return false;
  const certs = await fetch(`https://${domain}/cdn-cgi/access/certs`, { cf: { cacheTtl: 300, cacheEverything: true } });
  if (!certs.ok) throw Error('Could not load Access signing keys');
  const keys = (await certs.json()).keys || [];
  const jwk = keys.find(k => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) return false;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decodeBase64Url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
}
export async function onRequestGet({ request, env }) {
  try {
if (!env.ATDW_API_KEY) {
  return json({
    error: 'ATDW_API_KEY is missing in Preview',
    diagnostics: {
      keyExists: Object.prototype.hasOwnProperty.call(env, 'ATDW_API_KEY'),
      keyType: typeof env.ATDW_API_KEY,
      accessAudExists: Boolean(env.ACCESS_AUD),
      accessDomainExists: Boolean(env.ACCESS_TEAM_DOMAIN)
    }
  }, 500);
}if (!env.ATDW_API_KEY) {
  return json({
    error: 'ATDW_API_KEY is missing in Preview',
    diagnostics: {
      keyExists: Object.prototype.hasOwnProperty.call(env, 'ATDW_API_KEY'),
      keyType: typeof env.ATDW_API_KEY,
      accessAudExists: Boolean(env.ACCESS_AUD),
      accessDomainExists: Boolean(env.ACCESS_TEAM_DOMAIN)
    }
  }, 500);
}    const url = new URL('https://atlas.atdw-online.com.au/api/atlas/products');
    url.searchParams.set('key', env.ATDW_API_KEY);
    url.searchParams.set('cats', 'ACCOMM');
    url.searchParams.set('term', 'Flinders Island');
    url.searchParams.set('size', '10');
    url.searchParams.set('page', '1');
    url.searchParams.set('output', 'json');
  const response = await fetch(url.toString(), { headers: { Accept: 'application/json' }, redirect: 'manual' });
   return json({
  status: response.status,
  contentType: response.headers.get('content-type'),
  redirectLocation: response.headers.get('location'),
  responsePreview: body.slice(0, 200)
});
    if (!response.ok) return json({ connected: false, upstreamStatus: response.status, message: 'ATDW request failed; check credentials and endpoint parameters.' }, 502);
    let parsed;
    try { parsed = JSON.parse(body); } catch { return json({ connected: true, format: 'non-JSON', message: 'ATDW responded, but JSON output format needs checking. No data was imported.' }); }
    const items = Array.isArray(parsed) ? parsed : (parsed.products || parsed.Products || parsed.results || parsed.Results || parsed.items || parsed.Items);
    return json({ connected: true, category: 'ACCOMM', searchTerm: 'Flinders Island', returned: Array.isArray(items) ? items.length : null, responseKeys: Array.isArray(parsed) ? ['array'] : Object.keys(parsed).slice(0, 15), sampleNames: Array.isArray(items) ? items.slice(0, 5).map(x => x.name || x.Name || x.productName || '(name field unknown)') : [], note: 'Read-only test. Search results may not include all Furneaux properties. No data imported.' });
  } catch (err) {
    return json({ error: 'Connection test could not complete', detail: err.message }, 500);
  }
}
