
//
// Discover Flinders Island
// ATDW Postcode 7255 - All Categories Test
// PREVIEW ONLY - READ ONLY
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

  const token = request.headers.get(
    "Cf-Access-Jwt-Assertion"
  );

  if (!token) return false;

  const parts = token.split(".");
  if (parts.length !== 3) return false;

  let header;
  let payload;

  try {
    header = JSON.parse(
      new TextDecoder().decode(
        decodeBase64Url(parts[0])
      )
    );

    payload = JSON.parse(
      new TextDecoder().decode(
        decodeBase64Url(parts[1])
      )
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
    (
      typeof payload.nbf === "number" &&
      payload.nbf > now
    )
  ) {
    return false;
  }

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
    new TextEncoder().encode(
      `${parts[0]}.${parts[1]}`
    )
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
      ) {
        return match;
      }

      return String.fromCodePoint(number);
    }
  );
}

function getBlocks(xml, tag) {
  const escaped = tag.replace(
    /[.*+?^${}()|[\]\\]/g,
    "\\$&"
  );

  const regex = new RegExp(
    `<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}\\s*>`,
    "gi"
  );

  return [...xml.matchAll(regex)].map(
    match => match[1]
  );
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
  const data = new Uint8Array(bytes);

  let encoding = "utf-8";

  if (
    (data[0] === 0xFF && data[1] === 0xFE) ||
    /utf-16le/i.test(contentType)
  ) {
    encoding = "utf-16le";
  } else if (
    (data[0] === 0xFE && data[1] === 0xFF) ||
    /utf-16be/i.test(contentType)
  ) {
    encoding = "utf-16be";
  } else if (
    data.length > 4 &&
    data[0] === 0x3C &&
    data[1] === 0x00
  ) {
    encoding = "utf-16le";
  }

  return new TextDecoder(encoding)
    .decode(bytes)
    .replace(/^\uFEFF/, "");
}

async function searchPostcode(apiKey) {
  const url = new URL(
    "https://atlas.atdw-online.com.au/api/atlas/products"
  );

  url.searchParams.set("key", apiKey);

  // All categories within postcode 7255.
  url.searchParams.set("st", "TAS");

  url.searchParams.set(
    "additionalQuery",
    'productPostcode:("7255")'
  );

  // First page, up to 100 records.
  url.searchParams.set("size", "100");
  url.searchParams.set("pge", "1");
  url.searchParams.set("out", "xml");

  // No cats, term, region or radius restriction.

  const response = await fetch(url.toString(), {
    headers: {
      Accept: "application/xml"
    },
    redirect: "manual"
  });

  if (!response.ok) {
    return {
      status: response.status,
      error: "ATDW returned an HTTP error or redirect."
    };
  }

  const contentType =
    response.headers.get("content-type") || "";

  const bytes = await response.arrayBuffer();

  const xml = decodeResponse(
    bytes,
    contentType
  );

  if (!/<atdw_search_response(?:\s|>)/i.test(xml)) {
    return {
      status: response.status,
      error: "Unexpected response structure.",
      rootSample: xml.slice(0, 200)
    };
  }

  const records = getBlocks(
    xml,
    "product_record"
  );

  const products = records.map(record => ({
    atdwId: getField(record, "product_id"),
    name: getField(record, "product_name"),
    category: getField(
      record,
      "product_category_id"
    ),
    region: getField(record, "region"),
    area: getField(record, "area")
  }));

  const categoryCounts = {};

  for (const product of products) {
    const category =
      product.category || "Unknown";

    categoryCounts[category] =
      (categoryCounts[category] || 0) + 1;
  }

  return {
    status: response.status,
    recordsInResponse: records.length,
    page: 1,
    pageSize: 100,
    possibleMorePages: records.length === 100,
    categoryCounts,
    products
  };
}

export async function onRequestGet({
  request,
  env
}) {
  try {
    if (!(await verifyAccess(request, env))) {
      return json({
        error: "Unauthorised"
      }, 401);
    }

    const apiKey = env.ATDW_API_KEY;

    if (
      typeof apiKey !== "string" ||
      !apiKey.trim()
    ) {
      return json({
        error: "ATDW API key unavailable"
      }, 500);
    }

    const result = await searchPostcode(apiKey);

    if (result.error) {
      return json({
        connected: false,
        test: "ATDW Postcode 7255",
        ...result
      }, 502);
    }

    return json({
      connected: true,
      test: "All ATDW categories - Postcode 7255",
      geographicParameter: "additionalQuery",
      geographicValue: 'productPostcode:("7255")',
      state: "TAS",
      postcode: "7255",
      recordsReturned: result.recordsInResponse,
      page: result.page,
      pageSize: result.pageSize,
      possibleMorePages: result.possibleMorePages,
      categoryCounts: result.categoryCounts,
      products: result.products,
      note: [
        "Read-only preview test.",
        "No listings imported or modified.",
        "Production is untouched."
      ].join(" ")
    });

  } catch (err) {
    return json({
      error: "ATDW postcode test failed",
      message: "Check the Preview function logs."
    }, 500);
  }
}
