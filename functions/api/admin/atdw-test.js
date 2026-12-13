
//
// Discover Flinders Island - ATDW Tasmania Location Lookup
// Preview only. Read-only. No database changes.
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

function decodeXml(value) {
  return value.replace(
    /&(#x[0-9a-f]+|#[0-9]+|amp|lt|gt|quot|apos);/gi,
    (match, entity) => {
      const named = {
        amp: "&",
        lt: "<",
        gt: ">",
        quot: '"',
        apos: "'"
      };

      if (entity[0] !== "#") {
        return named[entity.toLowerCase()] || match;
      }

      const hex = entity[1]?.toLowerCase() === "x";
      const number = parseInt(
        entity.slice(hex ? 2 : 1),
        hex ? 16 : 10
      );

      if (
        !Number.isInteger(number) ||
        number < 0 ||
        number > 0x10FFFF ||
        (number >= 0xD800 && number <= 0xDFFF)
      ) return match;

      return String.fromCodePoint(number);
    }
  );
}

function getBlocks(xml, tag) {
  const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const regex = new RegExp(
    `<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}\\s*>`,
    "gi"
  );
  return [...xml.matchAll(regex)].map(match => match[1]);
}

function getField(xml, tag) {
  const block = getBlocks(xml, tag)[0];
  if (block === undefined) return null;

  return decodeXml(
    block
      .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
      .replace(/<[^>]*>/g, " ")
      .replace(/\s+/g, " ")
      .trim()
  ) || null;
}

function decodeResponse(bytes, contentType) {
  const encoding = /utf-16le/i.test(contentType)
    ? "utf-16le"
    : /utf-16be/i.test(contentType)
      ? "utf-16be"
      : "utf-8";

  return new TextDecoder(encoding)
    .decode(bytes)
    .replace(/^\uFEFF/, "");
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

    const endpoint = "regions";

    const url = new URL(
      `https://atlas.atdw-online.com.au/api/atlas/${endpoint}`
    );

    url.searchParams.set("key", apiKey);
    url.searchParams.set("st", "TAS");

    const response = await fetch(url.toString(), {
      headers: { Accept: "application/xml" },
      redirect: "manual"
    });

    if (response.status >= 300 && response.status < 400) {
      return json({
        connected: false,
        status: response.status,
        message: "ATDW returned a redirect."
      }, 502);
    }

    if (!response.ok) {
      return json({
        connected: false,
        status: response.status,
        message: "ATDW returned an HTTP error."
      }, 502);
    }

    const contentType =
      response.headers.get("content-type") || "";

    const bytes = await response.arrayBuffer();
    const xml = decodeResponse(bytes, contentType);

    const tags = [...xml.matchAll(
      /<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?>/g
    )].map(match => match[1]);

    const counts = {};

    for (const tag of tags) {
      counts[tag] = (counts[tag] || 0) + 1;
    }

    const repeatedTags = Object.entries(counts)
      .filter(([tag, count]) =>
        count > 1 &&
        !tag.startsWith("xml")
      )
      .sort((a, b) => b[1] - a[1])
      .slice(0, 15)
      .map(([tag, count]) => ({ tag, count }));

    const rootTag = tags.find(tag =>
      !tag.startsWith("xml")
    ) || null;

    const relevantTags = Object.keys(counts)
      .filter(tag =>
        /region|area|location|name|code|id/i.test(tag)
      )
      .slice(0, 40);

    const fields = {};

    for (const tag of relevantTags) {
      fields[tag] = getField(xml, tag);
    }

    return json({
      connected: true,
      status: response.status,
      endpoint,
      state: "TAS",
      rootTag,
      repeatedTags,
      fields,
      xmlSample: xml
        .replace(/<key>[\s\S]*?<\/key>/gi, "<key>[redacted]</key>")
        .slice(0, 3500),
      note: "Read-only location lookup. No listings imported or modified."
    });

  } catch (err) {
    return json({
      error: "ATDW location lookup failed",
      message: "Check the Preview function logs."
    }, 500);
  }
}
