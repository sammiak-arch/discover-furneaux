
//
// ATDW XML inspection - Preview only
// Read-only. No database changes.
//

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
  ) return false;

  const now = Math.floor(Date.now() / 1000);

  if (
    typeof payload.exp !== "number" ||
    payload.exp <= now ||
    (typeof payload.nbf === "number" && payload.nbf > now)
  ) return false;

  const certs = await fetch(
    `https://${domain}/cdn-cgi/access/certs`
  );

  if (!certs.ok) throw Error("Access signing keys unavailable");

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
    if (!(await verifyAccess(request, env))) {
      return json({ error: "Unauthorised" }, 401);
    }

    const apiKey = env.ATDW_API_KEY;

    if (typeof apiKey !== "string" || !apiKey.trim()) {
      return json({ error: "ATDW API key unavailable" }, 500);
    }

    const url = new URL(
      "https://atlas.atdw-online.com.au/api/atlas/products"
    );

    url.searchParams.set("key", apiKey);
    url.searchParams.set("cats", "ACCOMM");
    url.searchParams.set("term", "Flinders Island");
    url.searchParams.set("size", "10");
    url.searchParams.set("page", "1");
    url.searchParams.set("output", "json");

    const response = await fetch(url.toString(), {
      headers: { Accept: "application/json" },
      redirect: "manual"
    });

    const contentType =
      response.headers.get("content-type") || "unknown";

    if (response.status >= 300 && response.status < 400) {
      return json({
        status: response.status,
        responseFormat: "redirect",
        message: "ATDW returned a redirect."
      });
    }

    // Decode using the character encoding reported by ATDW.
    const bytes = await response.arrayBuffer();

    const encoding = /utf-16le/i.test(contentType)
      ? "utf-16le"
      : /utf-16be/i.test(contentType)
        ? "utf-16be"
        : "utf-8";

    const body = new TextDecoder(encoding).decode(bytes)
      .replace(/^\uFEFF/, "");

    // Extract structural XML element names only.
    // Do not return raw XML, business details or credentials.
    const tags = [...body.matchAll(
      /<([A-Za-z_][\w:.-]*)(?=[\s/>])/g
    )].map(match => match[1]);

    const counts = {};
    for (const tag of tags) {
      counts[tag] = (counts[tag] || 0) + 1;
    }

    const rootTag = tags[0] || null;

    const commonTags = Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([name, count]) => ({ name, count }));

    const looksLikeXml =
      /^\s*(?:<\?xml[^>]*\?>\s*)?</.test(body);

    const possibleErrorTags = tags.filter(
      tag => /^(?:\w+:)?(?:error|fault|exception)$/i.test(tag)
    );

    return json({
      connected: response.ok,
      status: response.status,
      contentType,
      encoding,
      responseFormat: looksLikeXml ? "XML" : "other",
      rootTag,
      commonTags,
      possibleErrorTags: [...new Set(possibleErrorTags)],
      responseBytes: bytes.byteLength,
      message: "XML structure inspected. No data imported."
    });

  } catch (err) {
    return json({
      error: "ATDW inspection failed",
      detail: "Check the Preview function logs."
    }, 500);
  }
}
