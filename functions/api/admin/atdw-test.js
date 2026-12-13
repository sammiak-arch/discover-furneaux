
//
// Discover Flinders Island
// Live ATDW API Retrieval
// PREVIEW ONLY - READ ONLY
//
// Default: all categories, postcode 7255
// Optional: ?productId=ATDW_ID for full product details
//

const ATDW_BASE =
  "https://atlas.atdw-online.com.au/api/atlas";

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
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const bytes = atob(
    base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")
  );

  return Uint8Array.from(
    bytes,
    c => c.charCodeAt(0)
  );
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

      const hex =
        entity[1]?.toLowerCase() === "x";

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
    /utf-16le/i.test(contentType) ||
    (
      data[0] === 0x3C &&
      data[1] === 0x00
    )
  ) {
    encoding = "utf-16le";
  } else if (
    (data[0] === 0xFE && data[1] === 0xFF) ||
    /utf-16be/i.test(contentType)
  ) {
    encoding = "utf-16be";
  }

  return new TextDecoder(encoding)
    .decode(bytes)
    .replace(/^\uFEFF/, "");
}

async function fetchAtdw(path, params, apiKey) {
  const url = new URL(`${ATDW_BASE}/${path}`);

  url.searchParams.set("key", apiKey);

  for (const [name, value] of Object.entries(params)) {
    url.searchParams.set(name, String(value));
  }

  const response = await fetch(url.toString(), {
    headers: {
      Accept: "application/xml"
    },
    redirect: "manual"
  });

  if (!response.ok) {
    throw Error(
      `ATDW ${path} request failed: HTTP ${response.status}`
    );
  }

  const contentType =
    response.headers.get("content-type") || "";

  const xml = decodeResponse(
    await response.arrayBuffer(),
    contentType
  );

  if (!xml.trim().startsWith("<")) {
    throw Error("ATDW returned an unexpected format");
  }

  return xml;
}

async function getCatalogue(apiKey) {
  const allProducts = new Map();
  const pageSize = 100;
  const maxPages = 20;

  let pagesFetched = 0;
  let morePages = false;

  for (let page = 1; page <= maxPages; page++) {
    const xml = await fetchAtdw(
      "products",
      {
        st: "TAS",
        additionalQuery:
          'productPostcode:("7255")',
        size: pageSize,
        pge: page,
        out: "xml"
      },
      apiKey
    );

    if (!/<atdw_search_response(?:\s|>)/i.test(xml)) {
      throw Error(
        "Unexpected ATDW catalogue response structure"
      );
    }

    const records = getBlocks(
      xml,
      "product_record"
    );

    pagesFetched++;

    for (const record of records) {
      const atdwId = getField(
        record,
        "product_id"
      );

      if (!atdwId) continue;

      allProducts.set(atdwId, {
        atdwId,
        name: getField(
          record,
          "product_name"
        ),
        category: getField(
          record,
          "product_category_id"
        ),
        region: getField(record, "region"),
        area: getField(record, "area")
      });
    }

    if (records.length < pageSize) {
      break;
    }

    if (page === maxPages) {
      morePages = true;
    }
  }

  const products = [...allProducts.values()];

  const categoryCounts = {};

  for (const product of products) {
    const category =
      product.category || "Unknown";

    categoryCounts[category] =
      (categoryCounts[category] || 0) + 1;
  }

  return {
    postcode: "7255",
    state: "TAS",
    recordsReturned: products.length,
    pagesFetched,
    morePages,
    categoryCounts,
    products
  };
}

async function getProduct(apiKey, productId) {
  const xml = await fetchAtdw(
    "product",
    {
      productId,
      out: "xml"
    },
    apiKey
  );

  // Preserve the complete ATDW response so
  // we can inspect all fields before mapping.
  return {
    atdwId: productId,
    name: getField(xml, "product_name"),
    category: getField(
      xml,
      "product_category_id"
    ),
    description: getField(
      xml,
      "product_description"
    ),
    rawXml: xml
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

    const requestUrl = new URL(request.url);

    const productId = requestUrl.searchParams.get(
      "productId"
    );

    // Full product retrieval when an ID is supplied.
    if (productId !== null) {
      if (!/^[a-f0-9]{24}$/i.test(productId)) {
        return json({
          error: "Invalid ATDW product ID"
        }, 400);
      }

      const product = await getProduct(
        apiKey,
        productId
      );

      return json({
        connected: true,
        source: "Live ATDW API",
        retrievedAt: new Date().toISOString(),
        mode: "full-product",
        product,
        readOnly: true
      });
    }

    // Default: current postcode catalogue.
    const catalogue = await getCatalogue(apiKey);

    return json({
      connected: true,
      source: "Live ATDW API",
      retrievedAt: new Date().toISOString(),
      mode: "catalogue",
      ...catalogue,
      readOnly: true,
      note:
        "Live API retrieval only. No database changes."
    });

  } catch (err) {
    console.error(
      "ATDW live retrieval failed:",
      err instanceof Error
        ? err.message
        : "Unknown error"
    );

    return json({
      connected: false,
      error: "ATDW live retrieval failed",
      message: "Check Preview function logs."
    }, 502);
  }
}
