// Read-only ATDW staging review. No writes to directory or staging.
const respond=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}});
function base64url(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  return Uint8Array.from(
    atob(normalized.padEnd(
      Math.ceil(normalized.length / 4) * 4, "="
    )),
    char => char.charCodeAt(0)
  );
}

async function authorised(request, env) {
  const domain = String(env.ACCESS_TEAM_DOMAIN || "")
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/$/, "");

  const audience = String(env.ACCESS_AUD || "").trim();

  if (
    !/^[a-z0-9-]+\.cloudflareaccess\.com$/i.test(domain) ||
    !audience
  ) {
    throw new Error("Cloudflare Access not configured");
  }

  const token = request.headers.get(
    "Cf-Access-Jwt-Assertion"
  );

  if (!token) return false;

  const parts = token.split(".");
  if (parts.length !== 3) return false;

  let header;
  let claims;

  try {
    header = JSON.parse(
      new TextDecoder().decode(base64url(parts[0]))
    );

    claims = JSON.parse(
      new TextDecoder().decode(base64url(parts[1]))
    );
  } catch {
    return false;
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    header.alg !== "RS256" ||
    typeof header.kid !== "string" ||
    claims.iss !== `https://${domain}` ||
    !Array.isArray(claims.aud) ||
    !claims.aud.includes(audience) ||
    typeof claims.exp !== "number" ||
    claims.exp <= now ||
    (typeof claims.nbf === "number" && claims.nbf > now)
  ) {
    return false;
  }

  const response = await fetch(
    `https://${domain}/cdn-cgi/access/certs`
  );

  if (!response.ok) {
    throw new Error("Access certificates unavailable");
  }

  const keys = (await response.json()).keys || [];

  const jwk = keys.find(
    item => item.kid === header.kid && item.kty === "RSA"
  );

  if (!jwk) return false;

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  return crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64url(parts[2]),
    new TextEncoder().encode(
      `${parts[0]}.${parts[1]}`
    )
  );
}


export async function onRequestGet({request,env}) {
 try {
  if (!(await authorised(request,env))) return respond({error:'Unauthorised'},401);
  if (!env.DB) return respond({error:'Preview DB binding unavailable'},503);
  const [products,runs,listings]=await Promise.all([
   env.DB.prepare('SELECT atdw_id, product_name, category, source_updated_at, last_seen_at, sync_status FROM atdw_products ORDER BY product_name').all(),
   env.DB.prepare('SELECT id, status, products_found, products_updated, completed_at, error_message FROM atdw_sync_runs ORDER BY id DESC LIMIT 10').all(),
   env.DB.prepare('SELECT id, name, status FROM listings ORDER BY name').all()
  ]);
  return respond({products:products.results||[],runs:runs.results||[],listings:listings.results||[]});
 }catch(error){console.error('ATDW review error',error);return respond({error:'Unable to read ATDW staging. Check Preview function logs and database schema.'},500);}
}
