
//
// Discover Flinders Island - ATDW Accommodation Preview
// Preview branch only. Read-only: no database changes.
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

// Decode common XML entities without requiring DOMParser.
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

    if (response.status >= 300 && response.status < 400) {
      return json({
        connected: false,
        status: response.status,
        message: "ATDW returned a redirect."
      });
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

    const encoding = /utf-16le/i.test(contentType)
      ? "utf-16le"
      : /utf-16be/i.test(contentType)
        ? "utf-16be"
        : "utf-8";

    const xml = new TextDecoder(encoding)
      .decode(bytes)
      .replace(/^\uFEFF/, "");

    if (!/<atdw_search_response(?:\s|>)/i.test(xml)) {
      return json({
        connected: true,
        status: response.status,
        message: "Unexpected response structure."
      });
    }

    // Inspect individual product records.
    const records = getBlocks(xml, "product_record");

    const products = records.map(record => {
      const addressBlock =
        getBlocks(record, "address")[0] || "";

      const description =
        getField(record, "product_description");

      return {
        atdwId: getField(record, "product_id"),
        productNumber: getField(record, "product_number"),
        name: getField(record, "product_name"),
        description: description
          ? description.slice(0, 350)
          : null,
        categoryId: getField(
          record, "product_category_id"
        ),
        address: getField(
          addressBlock, "address_line"
        ),
        region: getField(record, "region"),
        area: getField(record, "area"),
        updated: getField(
          record, "product_update_date"
        ),
        expires: getField(
          record, "atdw_expiry_date"
        ),
        hasImage: Boolean(
          getField(record, "product_image")
        )
      };
    });

    return json({
      connected: true,
      status: response.status,
      category: "ACCOMM",
      searchTerm: "Flinders Island",
      recordsInResponse: records.length,
      products,
      note: "Read-only preview. No listings imported or modified."
    });

  } catch (err) {
    return json({
      error: "ATDW preview failed",
      message: "Check the Preview function logs."
    }, 500);
  }
}
