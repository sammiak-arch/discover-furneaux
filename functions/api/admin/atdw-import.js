
//
// Discover Flinders Island
// ATDW staging importer - PREVIEW ONLY
//
// File: functions/api/admin/atdw-import.js
//
// GET ?batch=1 (then 2, 3, 4)
// Maximum 20 products per batch.
// Writes ONLY to atdw_products and atdw_sync_runs.
//

const BASE = "https://atlas.atdw-online.com.au/api/atlas";
const BATCH_SIZE = 20;

function respond(value, status = 200) {
  return new Response(JSON.stringify(value, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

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

export async function authorised(request, env) {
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

function decodeXmlResponse(buffer, contentType) {
  const bytes = new Uint8Array(buffer);
  let encoding = "utf-8";

  if (
    (bytes[0] === 0xff && bytes[1] === 0xfe) ||
    /utf-16le/i.test(contentType) ||
    (bytes[0] === 0x3c && bytes[1] === 0)
  ) {
    encoding = "utf-16le";
  } else if (
    (bytes[0] === 0xfe && bytes[1] === 0xff) ||
    /utf-16be/i.test(contentType)
  ) {
    encoding = "utf-16be";
  }

  return new TextDecoder(encoding)
    .decode(buffer)
    .replace(/^\uFEFF/, "");
}

function unescapeXml(value) {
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
        number > 0x10ffff ||
        (number >= 0xd800 && number <= 0xdfff)
      ) {
        return match;
      }

      return String.fromCodePoint(number);
    }
  );
}

function blocks(xml, tag) {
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

function field(xml, tag) {
  const value = blocks(xml, tag)[0];

  if (value === undefined) return null;

  return unescapeXml(
    value
      .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
      .replace(/<[^>]*>/g, " ")
      .trim()
  ) || null;
}

async function atdwRequest(apiKey, endpoint, params) {
  const url = new URL(`${BASE}/${endpoint}`);

  url.searchParams.set("key", apiKey);

  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, String(value));
  }

  const response = await fetch(url.toString(), {
    headers: { Accept: "application/xml" },
    redirect: "manual"
  });

  if (!response.ok) {
    throw new Error(
      `ATDW ${endpoint} returned HTTP ${response.status}`
    );
  }

  const xml = decodeXmlResponse(
    await response.arrayBuffer(),
    response.headers.get("content-type") || ""
  );

  if (!xml.trim().startsWith("<")) {
    throw new Error("Unexpected ATDW response format");
  }

  return xml;
}

async function fetchCatalogue(apiKey) {
  const results = new Map();

  // Safety cap: no more than 10 catalogue pages.
  for (let page = 1; page <= 10; page++) {
    const xml = await atdwRequest(
      apiKey,
      "products",
      {
        st: "TAS",
        additionalQuery: 'productPostcode:("7255")',
        size: 100,
        pge: page,
        out: "xml"
      }
    );

    if (!/<atdw_search_response(?:\s|>)/i.test(xml)) {
      throw new Error("Invalid ATDW catalogue response");
    }

    const records = blocks(xml, "product_record");

    for (const record of records) {
      const id = field(record, "product_id");

      if (!id) continue;

      results.set(id, {
        id,
        name: field(record, "product_name"),
        category: field(
          record,
          "product_category_id"
        )
      });
    }

    if (records.length < 100) {
      return [...results.values()]
        .sort((a, b) => a.id.localeCompare(b.id));
    }
  }

  throw new Error(
    "Catalogue exceeded safety page limit"
  );
}

async function fetchDetails(apiKey, product) {
  const xml = await atdwRequest(
    apiKey,
    "product",
    {
      productId: product.id,
      out: "xml"
    }
  );

  if (!/<atdw_data_results(?:\s|>)/i.test(xml)) {
    throw new Error(
      `Invalid product response: ${product.id}`
    );
  }

  // Verify the returned product identity.
  const match = xml.match(
    /<product_distribution\b[^>]*\bproduct_id="([^"]+)"/i
  );

  if (!match || match[1] !== product.id) {
    throw new Error(
      `Product identity mismatch: ${product.id}`
    );
  }

  const record = blocks(xml, "product_record")[0];

  if (!record) {
    throw new Error(
      `Missing product record: ${product.id}`
    );
  }

  return {
    id: product.id,
    name: field(record, "product_name") || product.name,
    category:
      field(record, "product_category_id") ||
      product.category,
    sourceUpdatedAt:
      field(record, "product_update_date"),
    rawXml: xml
  };
}

async function importProduct(db, product) {
  await db.prepare(`
    INSERT INTO atdw_products (
      atdw_id,
      product_name,
      category,
      source_updated_at,
      raw_data,
      last_seen_at,
      sync_status
    )
    VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, 'pending')
    ON CONFLICT(atdw_id) DO UPDATE SET
      product_name = excluded.product_name,
      category = excluded.category,
      source_updated_at = excluded.source_updated_at,
      raw_data = excluded.raw_data,
      last_seen_at = CURRENT_TIMESTAMP,
      sync_status = CASE
        WHEN atdw_products.sync_status = 'missing'
          THEN 'pending'
        ELSE atdw_products.sync_status
      END
  `).bind(
    product.id,
    product.name,
    product.category,
    product.sourceUpdatedAt,
    product.rawXml
  ).run();
}

export async function onRequestGet({ request, env }) {
  let runId = null;

  try {
    if (!(await authorised(request, env))) {
      return respond({ error: "Unauthorised" }, 401);
    }

    if (!env.DB) {
      return respond({
        error: "D1 database binding DB unavailable"
      }, 500);
    }

    const apiKey = env.ATDW_API_KEY;

    if (!apiKey) {
      return respond({
        error: "ATDW API key unavailable"
      }, 500);
    }

    const url = new URL(request.url);
    const batchValue =
      url.searchParams.get("batch") || "1";

    if (!/^[1-9]\d*$/.test(batchValue)) {
      return respond({
        error: "Batch must be a positive integer"
      }, 400);
    }

    const batchNumber = Number(batchValue);

    if (
      !Number.isSafeInteger(batchNumber) ||
      batchNumber > 100
    ) {
      return respond({
        error: "Batch number out of range"
      }, 400);
    }

    // Fetch and validate the catalogue before
    // writing anything to the database.
    const catalogue = await fetchCatalogue(apiKey);

    const totalBatches = Math.ceil(
      catalogue.length / BATCH_SIZE
    );

    if (batchNumber > totalBatches) {
      return respond({
        error: "Batch does not exist",
        totalBatches
      }, 400);
    }

    const offset = (batchNumber - 1) * BATCH_SIZE;

    const selected = catalogue.slice(
      offset,
      offset + BATCH_SIZE
    );

    // Fetch all full records before any product writes.
    // This avoids a partially imported batch if ATDW
    // fails during detail retrieval.
    const details = [];

    for (const product of selected) {
      details.push(
        await fetchDetails(apiKey, product)
      );
    }

    const created = await env.DB.prepare(`
      INSERT INTO atdw_sync_runs (
        status,
        products_found,
        products_updated
      )
      VALUES ('running', ?, 0)
    `).bind(catalogue.length).run();

    runId = created.meta?.last_row_id;

    if (!runId) {
      throw new Error("Could not create sync run");
    }

    let imported = 0;

    for (const product of details) {
      await importProduct(env.DB, product);
      imported++;
    }

    await env.DB.prepare(`
      UPDATE atdw_sync_runs
      SET
        completed_at = CURRENT_TIMESTAMP,
        status = 'completed',
        products_updated = ?
      WHERE id = ?
    `).bind(imported, runId).run();

    return respond({
      success: true,
      environment: "preview",
      source: "ATDW",
      postcode: "7255",
      catalogueCount: catalogue.length,
      batch: batchNumber,
      totalBatches,
      imported,
      runId,
      nextBatch:
        batchNumber < totalBatches
          ? batchNumber + 1
          : null,
      message:
        "Imported into staging only. Existing directory listings unchanged."
    });

  } catch (error) {
    const message =
      error instanceof Error
        ? error.message
        : "Unknown error";

    console.error("ATDW import error:", message);

    if (runId && env.DB) {
      try {
        await env.DB.prepare(`
          UPDATE atdw_sync_runs
          SET
            completed_at = CURRENT_TIMESTAMP,
            status = 'failed',
            error_message = ?
          WHERE id = ?
        `).bind(message, runId).run();
      } catch (loggingError) {
        console.error(
          "Could not record failed sync:",
          loggingError
        );
      }
    }

    return respond({
      success: false,
      error: "ATDW import failed",
      message: "Check Preview function logs."
    }, 502);
  }
}
