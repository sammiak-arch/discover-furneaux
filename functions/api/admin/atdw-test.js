
// Preview-only ATDW connectivity test.
// Requires Cloudflare Access authentication.
// No listings are imported or modified.

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const bytes = atob(
    base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")
  );
  return Uint8Array.from(bytes, c => c.charCodeAt(0));
}

async function verifyAccess(request, env) {
  const domain = (env.ACCESS_TEAM_DOMAIN || "")
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/$/, "");

  const aud = (env.ACCESS_AUD || "").trim();

  if (
    !domain ||
    !aud ||
    !/^[a-z0-9-]+\.cloudflareaccess\.com$/i.test(domain)
  ) {
    throw Error("Access verifier not configured");
  }

  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) return false;

  const parts = token.split(".");
  if (parts.length !== 3) return false;

  let header, payload;

  try {
    header = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(parts[0]))
    );
    payload = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(parts[1]))
    );
  } catch {
    return false;
  }

  if (
    header.alg !== "RS256" ||
    !header.kid ||
    payload.iss !== `https://${domain}` ||
    !Array.isArray(payload.aud) ||
    !payload.aud.includes(aud)
  ) {
    return false;
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    typeof payload.exp !== "number" ||
    payload.exp <= now ||
    (typeof payload.nbf === "number" && payload.nbf > now)
  ) {
    return false;
  }

  const certs = await fetch(
    `https://${domain}/cdn-cgi/access/certs`,
    { cf: { cacheTtl: 300, cacheEverything: true } }
  );

  if (!certs.ok) {
    throw Error("Could not load Access signing keys");
  }

  const keys = (await certs.json()).keys || [];
  const jwk = keys.find(
    k => k.kid === header.kid && k.kty === "RSA"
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
    decodeBase64Url(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );
}

export async function onRequestGet({ request, env }) {
  try {
    // Verify Cloudflare Access before running diagnostics.
    if (!(await verifyAccess(request, env))) {
      return json({ error: "Unauthorised" }, 401);
    }

    // Check API key availability without exposing its value.
    if (
      typeof env.ATDW_API_KEY !== "string" ||
      !env.ATDW_API_KEY.trim()
    ) {
      return json({
        error: "ATDW_API_KEY is missing in Preview",
        diagnostics: {
          keyExists: Object.prototype.hasOwnProperty.call(
            env, "ATDW_API_KEY"
          ),
          keyType: typeof env.ATDW_API_KEY
        }
      }, 500);
    }

    // ATDW test request.
    const url = new URL(
      "https://atlas.atdw-online.com.au/api/atlas/products"
    );

    url.searchParams.set("key", env.ATDW_API_KEY);
    url.searchParams.set("cats", "ACCOMM");
    url.searchParams.set("term", "Flinders Island");
    url.searchParams.set("size", "10");
    url.searchParams.set("page", "1");
    url.searchParams.set("output", "json");

    // Manual redirect handling prevents automatic forwarding.
    const response = await fetch(url.toString(), {
      headers: {
        Accept: "application/json"
      },
      redirect: "manual"
    });

    // Read the body after the response has been received.
    const body = await response.text();

    const contentType =
      response.headers.get("content-type") || "unknown";

    // Never expose raw response text or redirect URLs,
    // as these could contain credentials or private data.
    if (response.status >= 300 && response.status < 400) {
      return json({
        connected: false,
        status: response.status,
        contentType,
        responseFormat: "redirect",
        redirectPresent: Boolean(
          response.headers.get("location")
        ),
        message: "ATDW returned a redirect. No data imported."
      });
    }

    let parsed = null;
    let isJson = false;

    try {
      parsed = JSON.parse(body);
      isJson = true;
    } catch {
      // The response is not valid JSON.
    }

    let responseFormat = "unknown";

    if (isJson) {
      responseFormat = "JSON";
    } else if (
      contentType.includes("xml") ||
      body.trimStart().startsWith("<?xml")
    ) {
      responseFormat = "XML";
    } else if (
      contentType.includes("html") ||
      /<!doctype html|<html[\s>]/i.test(body.slice(0, 500))
    ) {
      responseFormat = "HTML";
    } else if (!body.trim()) {
      responseFormat = "empty";
    } else {
      responseFormat = "text or other";
    }

    const items = isJson
      ? (
          Array.isArray(parsed)
            ? parsed
            : (
                parsed?.products ||
                parsed?.Products ||
                parsed?.results ||
                parsed?.Results ||
                parsed?.items ||
                parsed?.Items
              )
        )
      : null;

    return json({
      connected: response.ok,
      status: response.status,
      contentType,
      responseFormat,
      isJson,
      returned: Array.isArray(items) ? items.length : null,
      responseKeys:
        isJson && parsed && !Array.isArray(parsed)
          && typeof parsed === "object"
          ? Object.keys(parsed).slice(0, 15)
          : [],
      message: response.ok
        ? "ATDW responded. Inspect the format and results."
        : "ATDW returned an HTTP error.",
      note: "Read-only test. No listings imported or modified."
    });

  } catch (err) {
    return json({
      error: "Connection test could not complete",
      detail: err.message
    }, 500);
  }
}
