/*
 * MacroTrack Gemini label-reader Worker
 * Deploy as a Cloudflare Worker. Add two Secrets:
 *   GEMINI_API_KEY = API key created in Google AI Studio
 *   APP_TOKEN      = a private random passphrase known only to you
 *   R2 binding     = BACKUPS -> macrotrack-backups
 *   D1 binding     = USAGE_DB -> macrotrack-usage-meter
 *   D1 table       = r2_usage_daily (create using macrotrack-usage-schema.sql)
 *
 * R2 safety budget over a rolling 32-day window: 5,000 Class A and 50,000
 * Class B operations. No daily upload cap. An R2 operation is blocked if the
 * D1 meter is unavailable or the reservation would exceed either ceiling.
 * The Worker stores only client-encrypted backup blobs in R2. It never receives
 * the backup encryption password or plaintext nutrition/cycle data. Never put
 * either secret in index.html or a public GitHub repository.
 */
const ALLOWED_ORIGIN = "https://cucumbe.github.io";
const MODEL = "gemini-3.5-flash-lite";
const MAX_IMAGE_BASE64_CHARS = 2_100_000;
const MAX_SHARED_DEVICES_PER_PROFILE = 2;
const MAX_SHARED_DEVICES_PER_WORKSPACE = 4;

// Cloud-backup safeguards. There is no daily upload cap.
// Storage is bounded by retaining at most 10 snapshots, each no larger than
// 2 MiB (20 MiB maximum at rest). Billable R2 operations are reserved through
// D1 before each R2 call. The 32-UTC-day rolling window safely spans a maximum
// 31-day Cloudflare billing period, including partial first/last UTC days.
const BACKUP_PREFIX = "macrotrack-backups/";
const MAX_BACKUP_BYTES = 2 * 1024 * 1024;
const MAX_BACKUPS_RETAINED = 10;
const MAX_BACKUP_STORAGE_BYTES = MAX_BACKUP_BYTES * MAX_BACKUPS_RETAINED;
const R2_CLASS_A_LIMIT = 5_000;
const R2_CLASS_B_LIMIT = 50_000;
const R2_USAGE_WINDOW_DAYS = 32;

// Best-effort per-isolate throttle. APP_TOKEN is the primary access control.
const requestBuckets = new Map();
const REQUEST_WINDOW_MS = 10 * 60 * 1000;
const MAX_REQUESTS_PER_WINDOW = 12;

const nutritionSchema = {
  type: "object",
  properties: {
    food_name: { type: "string", description: "Visible food or product name from the package or main heading of a written nutrition summary; empty if not readable." },
    nutrition_basis: { type: "string", description: "Exactly one of: per_100g, per_100ml, per_serving, per_package, unknown. Identify the basis printed on the label or clearly stated in the written summary." },
    serving_description: { type: "string", description: "Exact printed serving amount if the declaration is per serving or package. For a per-100-g declaration use 100 g. Empty if not stated." },
    serving_weight_g: { type: "string", description: "Serving mass in grams only when explicitly printed; for per_100g use 100; empty otherwise." },
    serving_quantity: { type: "string", description: "Count in the printed serving, such as 1 or 2, only when explicitly printed; empty otherwise." },
    serving_unit: { type: "string", description: "Serving unit such as pastry, piece, scoop, slice, or cup; empty if not stated." },
    package_weight_g: { type: "string", description: "Net package weight or clearly identified full-container nutrition-column amount in grams; do not use an ordinary portion size." },
    package_piece_count: { type: "string", description: "Total number of individual pieces in the complete package (for example 7 in '80 g ℮ - 7 pièces/stuks/Stück'); only when explicitly printed, otherwise empty." },
    calories_kcal: { type: "string", description: "Energy in kcal for the identified nutrition_basis, including a midpoint when the source gives a range. When kJ and kcal are both shown, use kcal, never kJ. Empty if unreadable." },
    protein_g: { type: "string", description: "Protein / eiwitten / protéines / Eiweiß grams for the identified nutrition_basis." },
    carbohydrates_g: { type: "string", description: "Carbohydrate / koolhydraten / glucides / Kohlenhydrate grams for the identified nutrition_basis." },
    total_fat_g: { type: "string", description: "Total fat / vetten / matières grasses / Fett grams for the identified nutrition_basis." },
    saturated_fat_g: { type: "string", description: "Saturated fat / verzadigde vetzuren / acides gras saturés / gesättigte Fettsäuren grams." },
    cholesterol_mg: { type: "string", description: "Cholesterol milligrams when explicitly listed; empty if absent." },
    sodium_mg: { type: "string", description: "Sodium in milligrams only if sodium is explicitly provided; convert an explicitly stated sodium gram amount to milligrams. Do not treat salt as sodium." },
    salt_g: { type: "string", description: "Salt / zout / sel / Salz grams for the identified nutrition_basis, if printed. Do not confuse with sodium." },
    salt_label_entry: { type: "string", description: "Copy the exact visible salt entry from the label or written summary, including its label and number or range plus unit, for example zout/sel/Salz: 0,66 g. Empty only if no salt entry is visible." },
    dietary_fiber_g: { type: "string", description: "Dietary fiber / voedingsvezels / fibres alimentaires / Ballaststoffe grams, if printed." },
    total_sugars_g: { type: "string", description: "Total sugars / suikers / sucres / Zucker grams, if printed." },
    added_sugars_g: { type: "string", description: "Added sugars only if explicitly listed; empty if absent." },
    potassium_mg: { type: "string", description: "Potassium milligrams only if explicitly listed; empty if absent." },
    polyunsaturated_fat_g: { type: "string", description: "Polyunsaturated fat grams only if separately listed; empty if absent." },
    monounsaturated_fat_g: { type: "string", description: "Monounsaturated fat grams only if separately listed; empty if absent." },
    trans_fat_g: { type: "string", description: "Trans fat grams only if separately listed; empty if absent." },
    vitamin_a_percent_dv: { type: "string", description: "Vitamin A as percent Daily Value (0-500). Prefer printed %DV. If only an amount in mcg RAE is printed, convert using 900 mcg RAE = 100% DV. Do not convert IU unless the form is explicit and unambiguous; otherwise empty." },
    vitamin_c_percent_dv: { type: "string", description: "Vitamin C as percent Daily Value (0-500). Prefer printed %DV. If only mg are printed, convert using 90 mg = 100% DV." },
    calcium_percent_dv: { type: "string", description: "Calcium as percent Daily Value (0-500). Prefer printed %DV. If only mg are printed, convert using 1300 mg = 100% DV." },
    iron_percent_dv: { type: "string", description: "Iron as percent Daily Value (0-500). Prefer printed %DV. If only mg are printed, convert using 18 mg = 100% DV." },
    confidence: { type: "string", description: "Overall reading confidence: high, medium, or low." },
    uncertain_fields: { type: "array", items: { type: "string" }, description: "Field names whose text or value was difficult to read or ambiguous." }
  },
  required: [
    "food_name", "nutrition_basis", "serving_description", "serving_weight_g",
    "serving_quantity", "serving_unit", "package_weight_g", "package_piece_count", "calories_kcal",
    "protein_g", "carbohydrates_g", "total_fat_g", "saturated_fat_g",
    "cholesterol_mg", "sodium_mg", "salt_g", "salt_label_entry", "dietary_fiber_g",
    "total_sugars_g", "added_sugars_g", "potassium_mg",
    "polyunsaturated_fat_g", "monounsaturated_fat_g", "trans_fat_g",
    "vitamin_a_percent_dv", "vitamin_c_percent_dv", "calcium_percent_dv", "iron_percent_dv",
    "confidence", "uncertain_fields"
  ]
};

const NUTRIENT_ESTIMATE_FIELDS = Object.freeze([
  "calories_kcal", "protein_g", "carbohydrates_g", "total_fat_g", "saturated_fat_g",
  "cholesterol_mg", "sodium_mg", "salt_g", "dietary_fiber_g", "total_sugars_g",
  "added_sugars_g", "potassium_mg", "polyunsaturated_fat_g", "monounsaturated_fat_g",
  "trans_fat_g", "vitamin_a_percent_dv", "vitamin_c_percent_dv", "calcium_percent_dv", "iron_percent_dv"
]);

function numericEstimateToken(value) {
  const number = Number(String(value || "").replace(/[<>≤≥~≈]/g, "").replace(/\s+/g, "").replace(",", "."));
  return Number.isFinite(number) && number >= 0 ? number : NaN;
}

function formatNutritionEstimate(value) {
  if (!Number.isFinite(value) || value < 0) return "";
  return String(Number(value.toFixed(4)));
}

const MILLIGRAM_NUTRIENT_FIELDS = new Set(["cholesterol_mg", "sodium_mg", "potassium_mg"]);
const GRAM_NUTRIENT_FIELDS = new Set([
  "protein_g", "carbohydrates_g", "total_fat_g", "saturated_fat_g", "salt_g",
  "dietary_fiber_g", "total_sugars_g", "added_sugars_g", "polyunsaturated_fat_g",
  "monounsaturated_fat_g", "trans_fat_g"
]);

export function normalizeNutritionField(field, value) {
  const normalized = normalizeNutritionEstimate(value);
  if (normalized === "") return "";
  const raw = String(value || "");
  const hasMilligrams = /\bmg\b/i.test(raw);
  const hasGrams = /\b(?:g|grams?)\b/i.test(raw);
  let amount = Number(normalized);
  if (MILLIGRAM_NUTRIENT_FIELDS.has(field) && hasGrams && !hasMilligrams) amount *= 1000;
  if (GRAM_NUTRIENT_FIELDS.has(field) && hasMilligrams && !hasGrams) amount /= 1000;
  return formatNutritionEstimate(amount);
}

// Convert a single estimate or range to one numeric string. When a range is
// supplied, average its first two endpoints; ignore later parenthetical values.
export function normalizeNutritionEstimate(value) {
  if (value === null || value === undefined || String(value).trim() === "") return "";
  const raw = String(value).replace(/\u00a0/g, " ").replace(/−/g, "–").trim();
  const first = raw.match(/[<>≤≥~≈]?\s*\d+(?:[.,]\d+)?/);
  if (!first) return "";

  const low = numericEstimateToken(first[0]);
  if (!Number.isFinite(low)) return "";

  const remainder = raw.slice(first.index + first[0].length);
  const range = remainder.match(/^\s*(?:(?:kcal|kilocalories?|g|mg|mcg|μg|µg|%|kj|kJ)\s*)?(?:–|—|-|\bto\b)\s*[~≈]?\s*([<>≤≥]?\s*\d+(?:[.,]\d+)?)/i);
  if (range) {
    const high = numericEstimateToken(range[1]);
    if (Number.isFinite(high)) return formatNutritionEstimate((low + high) / 2);
  }
  return formatNutritionEstimate(low);
}

function parseSaltLabelEntry(text) {
  const value = String(text || "").replace(/\u00a0/g, " ");
  // Accept both a single printed value and a range from a nutrition summary,
  // including formats that repeat the unit after both range endpoints.
  const match = value.match(/\b(?:zout|sel|salz|salt)(?:\s*\/\s*(?:zout|sel|salz|salt))*\s*[:=]?\s*([<>≤≥~≈]?\s*\d+(?:[.,]\d+)?)\s*(mg|g)?\s*(?:[–—-]\s*([<>≤≥~≈]?\s*\d+(?:[.,]\d+)?)\s*(mg|g)?)?/i);
  if (!match) return "";
  const first = numericEstimateToken(match[1]);
  const second = match[3] ? numericEstimateToken(match[3]) : NaN;
  if (!Number.isFinite(first)) return "";
  const amount = Number.isFinite(second) ? (first + second) / 2 : first;
  const unit = String(match[4] || match[2] || "").toLowerCase();
  if (unit !== "g" && unit !== "mg") return "";
  return String(Number((unit === "mg" ? amount / 1000 : amount).toFixed(4)));
}

function json(data, status = 200, origin = ALLOWED_ORIGIN) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    }
  });
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Shared-workspace authentication. Device tokens are random 256-bit values;
// only SHA-256 hashes are stored in D1. Each of the two profiles may use up to
// two authorized installations (four devices total). The encrypted workspace
// snapshot is opaque to this Worker and is decrypted only by authorized browsers.
async function sha256Hex(value) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(value))));
  return [...digest].map(x => x.toString(16).padStart(2, "0")).join("");
}
function randomHex(byteLength = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return [...bytes].map(x => x.toString(16).padStart(2, "0")).join("");
}
function bearerToken(request) {
  return (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
}
async function getSharedDevice(request, db) {
  const token = bearerToken(request);
  if (!/^[a-f0-9]{64}$/i.test(token)) return null;
  const tokenHash = await sha256Hex(token);
  return await db.prepare(`
    SELECT token_hash, workspace_id, device_id, profile_id, role
    FROM mt_shared_devices
    WHERE token_hash = ? AND revoked_at IS NULL
  `).bind(tokenHash).first();
}
function validSharedId(value) {
  return typeof value === "string" && /^[a-zA-Z0-9_-]{8,80}$/.test(value);
}

function getOutputText(payload) {
  if (typeof payload?.output_text === "string") return payload.output_text;
  const collections = [payload?.output, payload?.steps, payload?.interaction?.output];
  for (const collection of collections) {
    if (!Array.isArray(collection)) continue;
    for (const item of collection) {
      const content = item?.content || item?.parts || [];
      if (Array.isArray(content)) {
        for (const part of content) {
          if (typeof part?.text === "string") return part.text;
        }
      }
      if (typeof item?.text === "string") return item.text;
    }
  }
  return "";
}

function getClientIp(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

function rateLimited(ip) {
  const now = Date.now();
  let entry = requestBuckets.get(ip);
  if (!entry || now - entry.startedAt > REQUEST_WINDOW_MS) {
    entry = { startedAt: now, count: 0 };
  }
  entry.count += 1;
  requestBuckets.set(ip, entry);
  if (requestBuckets.size > 1000) {
    for (const [key, value] of requestBuckets) {
      if (now - value.startedAt > REQUEST_WINDOW_MS) requestBuckets.delete(key);
    }
  }
  return entry.count > MAX_REQUESTS_PER_WINDOW;
}

function getR2UsageWindow() {
  const now = new Date();
  const day = now.toISOString().slice(0, 10);
  const utcMidnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const cutoff = new Date(utcMidnight - (R2_USAGE_WINDOW_DAYS - 1) * 86400000)
    .toISOString().slice(0, 10);
  return { day, cutoff };
}

async function readR2Usage(db, cutoff) {
  const row = await db.prepare(`
    SELECT
      COALESCE(SUM(class_a), 0) AS classAUsed,
      COALESCE(SUM(class_b), 0) AS classBUsed
    FROM r2_usage_daily
    WHERE day >= ?
  `).bind(cutoff).first();
  const classAUsed = Number(row?.classAUsed || 0);
  const classBUsed = Number(row?.classBUsed || 0);
  return {
    windowDays: R2_USAGE_WINDOW_DAYS,
    windowStartUtc: cutoff,
    windowEndUtc: new Date().toISOString().slice(0, 10),
    classA: { used: classAUsed, limit: R2_CLASS_A_LIMIT, remaining: Math.max(0, R2_CLASS_A_LIMIT - classAUsed) },
    classB: { used: classBUsed, limit: R2_CLASS_B_LIMIT, remaining: Math.max(0, R2_CLASS_B_LIMIT - classBUsed) }
  };
}

async function reserveR2Usage(db, classA, classB) {
  if (!Number.isInteger(classA) || !Number.isInteger(classB) || classA < 0 || classB < 0 || (classA + classB) < 1) {
    return { ok: false, status: 500, error: "Invalid internal R2 usage reservation." };
  }

  const { day, cutoff } = getR2UsageWindow();
  try {
    // One atomic D1 statement checks the rolling totals and reserves the
    // operation budget before R2 is called. A missing RETURNING row means the
    // requested operation would cross one of the safety ceilings.
    const reserved = await db.prepare(`
      INSERT INTO r2_usage_daily (day, class_a, class_b)
      SELECT ?, ?, ?
      WHERE (
        SELECT
          COALESCE(SUM(class_a), 0) + ? <= ?
          AND COALESCE(SUM(class_b), 0) + ? <= ?
        FROM r2_usage_daily
        WHERE day >= ?
      )
      ON CONFLICT(day) DO UPDATE SET
        class_a = r2_usage_daily.class_a + excluded.class_a,
        class_b = r2_usage_daily.class_b + excluded.class_b
      RETURNING day
    `).bind(day, classA, classB, classA, R2_CLASS_A_LIMIT, classB, R2_CLASS_B_LIMIT, cutoff).first();

    if (reserved) return { ok: true };

    const usage = await readR2Usage(db, cutoff);
    const blockedClass = classA > 0 && usage.classA.remaining < classA ? "Class A" : "Class B";
    return {
      ok: false,
      status: 429,
      error: `MacroTrack reached its ${blockedClass} R2 safety budget. No R2 operation was performed. Try again after older usage leaves the rolling ${R2_USAGE_WINDOW_DAYS}-day window.`,
      usage
    };
  } catch (error) {
    // Fail closed: if the meter is missing or unavailable, never make an R2
    // request whose cost could otherwise exceed the configured free-usage cap.
    return {
      ok: false,
      status: 503,
      error: "The R2 usage safeguard is unavailable. The backup operation was blocked to prevent unmetered R2 usage. Check the USAGE_DB binding and r2_usage_daily table."
    };
  }
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (request.method === "OPTIONS") {
      if (origin !== ALLOWED_ORIGIN) return new Response(null, { status: 403 });
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
          "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
          "Access-Control-Max-Age": "86400",
          "Vary": "Origin"
        }
      });
    }

    const url = new URL(request.url);
    if (url.pathname === "/health" && request.method === "GET") {
      let usageMeterReady = false;
      let sharedWorkspaceReady = false;
      if (env.USAGE_DB) {
        try {
          await env.USAGE_DB.prepare("SELECT day FROM r2_usage_daily ORDER BY day DESC LIMIT 1").first();
          usageMeterReady = true;
        } catch {
          usageMeterReady = false;
        }
        try {
          await env.USAGE_DB.prepare("SELECT workspace_id FROM mt_shared_spaces LIMIT 1").first();
          await env.USAGE_DB.prepare("SELECT token_hash FROM mt_shared_devices LIMIT 1").first();
          await env.USAGE_DB.prepare("SELECT invite_hash FROM mt_shared_invites LIMIT 1").first();
          sharedWorkspaceReady = true;
        } catch {
          sharedWorkspaceReady = false;
        }
      }
      return json({
        ok: true,
        model: MODEL,
        configured: Boolean(env.GEMINI_API_KEY && env.APP_TOKEN),
        usageMeterConfigured: Boolean(env.USAGE_DB),
        usageMeterReady,
        backupsConfigured: Boolean(env.APP_TOKEN && env.BACKUPS && usageMeterReady),
        sharedWorkspaceConfigured: Boolean(env.USAGE_DB),
        sharedWorkspaceReady,
        sharedWorkspaceStorage: "encrypted D1 snapshots (does not use R2 Class A/B budgets)",
        sharedWorkspaceLimits: {
          devicesPerProfile: MAX_SHARED_DEVICES_PER_PROFILE,
          devicesPerWorkspace: MAX_SHARED_DEVICES_PER_WORKSPACE
        },
        backupLimits: {
          maxBackupBytes: MAX_BACKUP_BYTES,
          maxRetainedBackups: MAX_BACKUPS_RETAINED,
          maxRetainedBytes: MAX_BACKUP_STORAGE_BYTES,
          r2ClassAOperationsPerRollingWindow: R2_CLASS_A_LIMIT,
          r2ClassBOperationsPerRollingWindow: R2_CLASS_B_LIMIT,
          r2UsageWindowDays: R2_USAGE_WINDOW_DAYS,
          dailyUploadLimit: null
        }
      }, 200, origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "*");
    }

    if (origin !== ALLOWED_ORIGIN) return json({ ok: false, error: "Origin not allowed." }, 403);


    // Two-person shared coaching workspace. Data is encrypted in the browser
    // before it reaches D1. APP_TOKEN is used only to create the first space;
    // joined devices authenticate with their own random, revocable device token.
    if (url.pathname.startsWith("/shared/")) {
      if (!env.USAGE_DB) return json({ ok: false, error: "D1 binding USAGE_DB is unavailable." }, 503);

      if (url.pathname === "/shared/device/recover" && request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const priorDeviceId = body?.priorDeviceId;
        const newDeviceId = body?.newDeviceId;
        const deviceToken = String(body?.newDeviceToken || "");
        if (!validSharedId(priorDeviceId) || !validSharedId(newDeviceId) || newDeviceId === priorDeviceId || !/^[a-f0-9]{64}$/i.test(deviceToken)) {
          return json({ ok: false, error: "The recovery identifiers or replacement device token are invalid." }, 400);
        }
        const tokenHash = await sha256Hex(deviceToken);
        try {
          const device = await getSharedDevice(request, env.USAGE_DB);
          if (!device) {
            // A previous request may have committed just before the browser lost
            // its response. A locally persisted pending token can safely confirm
            // that exact replacement without reviving the old token.
            const replacement = await env.USAGE_DB.prepare(`
              SELECT profile_id, role FROM mt_shared_devices
              WHERE token_hash = ? AND workspace_id = ? AND device_id = ? AND revoked_at IS NULL
              LIMIT 1
            `).bind(tokenHash, body?.workspaceId || "", newDeviceId).first();
            if (replacement && replacement.profile_id === body?.profileId &&
                await env.USAGE_DB.prepare(`SELECT device_id FROM mt_shared_devices WHERE workspace_id = ? AND profile_id = ? AND device_id = ? AND role = ? LIMIT 1`)
                  .bind(body.workspaceId, body.profileId, priorDeviceId, replacement.role).first()) {
              return json({ ok: true, workspaceId: body.workspaceId, profileId: replacement.profile_id, deviceId: newDeviceId, deviceToken, role: replacement.role, recoveredExistingRotation: true });
            }
            return json({ ok: false, error: "This device is not authorized for the shared space, and the pending replacement could not be verified." }, 401);
          }
          if (priorDeviceId !== device.device_id || body?.workspaceId !== device.workspace_id || body?.profileId !== device.profile_id) {
            return json({ ok: false, error: "The recovery file does not match this authorized device or shared profile." }, 400);
          }
          const existingToken = await env.USAGE_DB.prepare("SELECT token_hash FROM mt_shared_devices WHERE token_hash = ? LIMIT 1").bind(tokenHash).first();
          if (existingToken) return json({ ok: false, error: "The replacement device token has already been used. Start the recovery again from its encrypted file." }, 409);
          const workspaceCount = await env.USAGE_DB.prepare(`
            SELECT COUNT(*) AS n FROM mt_shared_devices
            WHERE workspace_id = ? AND revoked_at IS NULL AND token_hash <> ?
          `).bind(device.workspace_id, device.token_hash).first();
          if (Number(workspaceCount?.n || 0) >= MAX_SHARED_DEVICES_PER_WORKSPACE) {
            return json({ ok: false, error: "The shared space has no free device slot for this replacement. Revoke an obsolete installation first." }, 409);
          }
          const profileCount = await env.USAGE_DB.prepare(`
            SELECT COUNT(*) AS n FROM mt_shared_devices
            WHERE workspace_id = ? AND profile_id = ? AND revoked_at IS NULL AND token_hash <> ?
          `).bind(device.workspace_id, device.profile_id, device.token_hash).first();
          if (Number(profileCount?.n || 0) >= MAX_SHARED_DEVICES_PER_PROFILE) {
            return json({ ok: false, error: "This profile has no free installation slot for the replacement." }, 409);
          }
          const collision = await env.USAGE_DB.prepare(`
            SELECT device_id FROM mt_shared_devices
            WHERE workspace_id = ? AND device_id = ? AND revoked_at IS NULL
            LIMIT 1
          `).bind(device.workspace_id, newDeviceId).first();
          if (collision) return json({ ok: false, error: "The replacement device identifier is already in use. Try again." }, 409);
          const now = new Date().toISOString();
          // D1 batch is transactional. The INSERT is conditional on the previous
          // UPDATE revoking exactly one active token; a recovery file cannot be replayed.
          const results = await env.USAGE_DB.batch([
            env.USAGE_DB.prepare(`
              UPDATE mt_shared_devices SET revoked_at = ?
              WHERE token_hash = ? AND workspace_id = ? AND device_id = ? AND revoked_at IS NULL
            `).bind(now, device.token_hash, device.workspace_id, device.device_id),
            env.USAGE_DB.prepare(`
              INSERT INTO mt_shared_devices (token_hash, workspace_id, device_id, profile_id, role, created_at)
              SELECT ?, ?, ?, ?, ?, ? WHERE changes() = 1
            `).bind(tokenHash, device.workspace_id, newDeviceId, device.profile_id, device.role, now)
          ]);
          if (Number(results?.[0]?.meta?.changes || 0) !== 1 || Number(results?.[1]?.meta?.changes || 0) !== 1) {
            return json({ ok: false, error: "This recovery file has already been used or its device token is no longer active." }, 409);
          }
          return json({ ok: true, workspaceId: device.workspace_id, profileId: device.profile_id, deviceId: newDeviceId, deviceToken, role: device.role, rotatedAt: now });
        } catch (error) {
          return json({ ok: false, error: "Could not replace the recovered device credential. The shared workspace was not changed. " + (error?.message || "") }, 503);
        }
      }

      if (url.pathname === "/shared/owner/recover" && request.method === "POST") {
        if (!env.APP_TOKEN || !safeEqual(bearerToken(request), env.APP_TOKEN)) {
          return json({ ok: false, error: "Owner recovery requires the private APP_TOKEN." }, 401);
        }
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const workspaceId = body?.workspaceId;
        const profileId = body?.profileId;
        const priorDeviceId = body?.priorDeviceId;
        const newDeviceId = body?.newDeviceId;
        if (!validSharedId(workspaceId) || !validSharedId(profileId) || !validSharedId(priorDeviceId) || !validSharedId(newDeviceId)) {
          return json({ ok: false, error: "Workspace, owner profile, or device identifier is invalid." }, 400);
        }
        if (body?.confirmRotateOwnerDevices !== true) {
          return json({ ok: false, error: "Owner recovery requires explicit confirmation to rotate previous owner-device credentials." }, 400);
        }
        try {
          const space = await env.USAGE_DB.prepare("SELECT workspace_id FROM mt_shared_spaces WHERE workspace_id = ?").bind(workspaceId).first();
          if (!space) return json({ ok: false, error: "The existing shared space was not found. Owner recovery cannot create a replacement workspace." }, 404);
          // The encrypted backup identifies a device that previously held the
          // owner role. Require that historical record; never promote an arbitrary
          // member profile or create a new owner profile through this endpoint.
          const priorOwner = await env.USAGE_DB.prepare(`
            SELECT device_id FROM mt_shared_devices
            WHERE workspace_id = ? AND profile_id = ? AND device_id = ? AND role = 'owner'
            ORDER BY created_at ASC LIMIT 1
          `).bind(workspaceId, profileId, priorDeviceId).first();
          if (!priorOwner) return json({ ok: false, error: "The backup does not identify a previously authorized owner installation for this shared space." }, 403);
          const otherActive = await env.USAGE_DB.prepare(`
            SELECT COUNT(*) AS n FROM mt_shared_devices
            WHERE workspace_id = ? AND revoked_at IS NULL AND NOT (role = 'owner' AND profile_id = ?)
          `).bind(workspaceId, profileId).first();
          if (Number(otherActive?.n || 0) >= MAX_SHARED_DEVICES_PER_WORKSPACE) {
            return json({ ok: false, error: "The shared space has no available device slot for owner recovery. Revoke an obsolete partner installation first." }, 409);
          }
          const deviceToken = randomHex(32);
          const tokenHash = await sha256Hex(deviceToken);
          const now = new Date().toISOString();
          // D1 batch is transactional: all active owner tokens are revoked and
          // exactly one replacement token is inserted, or neither change commits.
          await env.USAGE_DB.batch([
            env.USAGE_DB.prepare(`
              UPDATE mt_shared_devices SET revoked_at = ?
              WHERE workspace_id = ? AND profile_id = ? AND role = 'owner' AND revoked_at IS NULL
            `).bind(now, workspaceId, profileId),
            env.USAGE_DB.prepare(`
              INSERT INTO mt_shared_devices (token_hash, workspace_id, device_id, profile_id, role, created_at)
              VALUES (?, ?, ?, ?, 'owner', ?)
            `).bind(tokenHash, workspaceId, newDeviceId, profileId, now)
          ]);
          return json({ ok: true, workspaceId, profileId, deviceId: newDeviceId, deviceToken, role: "owner", rotatedAt: now });
        } catch (error) {
          return json({ ok: false, error: "Could not recover owner access. The existing shared workspace was not replaced. " + (error?.message || "") }, 503);
        }
      }

      if (url.pathname === "/shared/create" && request.method === "POST") {
        if (!env.APP_TOKEN || !safeEqual(bearerToken(request), env.APP_TOKEN)) {
          return json({ ok: false, error: "The workspace creator must provide the private APP_TOKEN." }, 401);
        }
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const workspaceId = body?.workspaceId;
        const profileId = body?.profileId;
        const deviceId = body?.deviceId;
        if (!validSharedId(workspaceId) || !validSharedId(profileId) || !validSharedId(deviceId)) {
          return json({ ok: false, error: "Workspace, profile, or device identifier is invalid." }, 400);
        }
        const deviceToken = randomHex(32);
        const tokenHash = await sha256Hex(deviceToken);
        const now = new Date().toISOString();
        try {
          await env.USAGE_DB.batch([
            env.USAGE_DB.prepare(`INSERT INTO mt_shared_spaces (workspace_id, revision, encrypted_snapshot, created_at, updated_at) VALUES (?, 0, '', ?, ?)`).bind(workspaceId, now, now),
            env.USAGE_DB.prepare(`INSERT INTO mt_shared_devices (token_hash, workspace_id, device_id, profile_id, role, created_at) VALUES (?, ?, ?, ?, 'owner', ?)`).bind(tokenHash, workspaceId, deviceId, profileId, now)
          ]);
          return json({ ok: true, workspaceId, profileId, deviceId, deviceToken, revision: 0 });
        } catch {
          return json({ ok: false, error: "Could not create the shared space. It may already exist; check your local setup before retrying." }, 409);
        }
      }

      if (url.pathname === "/shared/invite" && request.method === "POST") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const inviteToken = String(body?.inviteToken || "");
        const wrappedKey = body?.wrappedKey;
        const profileId = body?.profileId;
        const profileName = String(body?.profileName || "Profile").slice(0, 60);
        if (!/^[a-f0-9]{64}$/i.test(inviteToken) || !validSharedId(profileId) || !wrappedKey || typeof wrappedKey !== "object") {
          return json({ ok: false, error: "Invitation information is incomplete or invalid." }, 400);
        }
        const wrappedText = JSON.stringify(wrappedKey);
        if (wrappedText.length > 6000 || !wrappedKey.salt || !wrappedKey.iv || !wrappedKey.ciphertext) {
          return json({ ok: false, error: "Wrapped workspace key is invalid." }, 400);
        }
        // Any authorized installation may pair another installation for its
        // own profile. Only an owner installation may invite the other profile.
        if (profileId !== device.profile_id && device.role !== "owner") {
          return json({ ok: false, error: "You can only pair another device for your own profile." }, 403);
        }
        const activeProfileCount = await env.USAGE_DB.prepare(`
          SELECT COUNT(*) AS n FROM mt_shared_devices
          WHERE workspace_id = ? AND profile_id = ? AND revoked_at IS NULL
        `).bind(device.workspace_id, profileId).first();
        if (Number(activeProfileCount?.n || 0) >= MAX_SHARED_DEVICES_PER_PROFILE) {
          return json({ ok: false, error: `This profile already has ${MAX_SHARED_DEVICES_PER_PROFILE} active devices. Revoke an installation before adding another.` }, 409);
        }
        const activeWorkspaceCount = await env.USAGE_DB.prepare(`
          SELECT COUNT(*) AS n FROM mt_shared_devices
          WHERE workspace_id = ? AND revoked_at IS NULL
        `).bind(device.workspace_id).first();
        if (Number(activeWorkspaceCount?.n || 0) >= MAX_SHARED_DEVICES_PER_WORKSPACE) {
          return json({ ok: false, error: `This shared space has reached its ${MAX_SHARED_DEVICES_PER_WORKSPACE}-device limit. Revoke an installation before adding another.` }, 409);
        }
        const inviteHash = await sha256Hex(inviteToken);
        const now = new Date();
        const createdAt = now.toISOString();
        const expiresAt = new Date(now.getTime() + 15 * 60 * 1000).toISOString();
        try {
          // Keep one outstanding invitation per profile. Invitations are
          // single-use and carry only a wrapped copy of the workspace key.
          await env.USAGE_DB.prepare(`
            UPDATE mt_shared_invites SET used_at = ?
            WHERE workspace_id = ? AND profile_id = ? AND used_at IS NULL
          `).bind(createdAt, device.workspace_id, profileId).run();
          await env.USAGE_DB.prepare(`
            INSERT INTO mt_shared_invites (invite_hash, workspace_id, profile_id, profile_name, wrapped_key, expires_at, created_at, used_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
          `).bind(inviteHash, device.workspace_id, profileId, profileName, wrappedText, expiresAt, createdAt).run();
          return json({ ok: true, expiresAt, profileId, profileName });
        } catch {
          return json({ ok: false, error: "Could not create the invitation. Generate a new invitation code and try again." }, 409);
        }
      }

      if (url.pathname === "/shared/join" && request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const inviteToken = String(body?.inviteToken || "");
        const deviceId = String(body?.deviceId || "");
        if (!/^[a-f0-9]{64}$/i.test(inviteToken) || !validSharedId(deviceId)) {
          return json({ ok: false, error: "Invitation code is invalid." }, 400);
        }
        const inviteHash = await sha256Hex(inviteToken);
        const now = new Date().toISOString();
        try {
          const invite = await env.USAGE_DB.prepare(`
            UPDATE mt_shared_invites SET used_at = ?
            WHERE invite_hash = ? AND used_at IS NULL AND expires_at > ?
            RETURNING workspace_id, profile_id, profile_name, wrapped_key
          `).bind(now, inviteHash, now).first();
          if (!invite) return json({ ok: false, error: "This invitation has expired or has already been used. Ask for a fresh invitation." }, 410);
          const exists = await env.USAGE_DB.prepare("SELECT workspace_id FROM mt_shared_spaces WHERE workspace_id = ?").bind(invite.workspace_id).first();
          if (!exists) return json({ ok: false, error: "The shared space no longer exists." }, 404);
          const activeCount = await env.USAGE_DB.prepare(`SELECT COUNT(*) AS n FROM mt_shared_devices WHERE workspace_id = ? AND revoked_at IS NULL`).bind(invite.workspace_id).first();
          const profileCount = await env.USAGE_DB.prepare(`SELECT COUNT(*) AS n FROM mt_shared_devices WHERE workspace_id = ? AND profile_id = ? AND revoked_at IS NULL`).bind(invite.workspace_id, invite.profile_id).first();
          if (Number(activeCount?.n || 0) >= MAX_SHARED_DEVICES_PER_WORKSPACE) throw new Error(`This shared space already has ${MAX_SHARED_DEVICES_PER_WORKSPACE} active devices. Revoke an installation before joining.`);
          if (Number(profileCount?.n || 0) >= MAX_SHARED_DEVICES_PER_PROFILE) throw new Error(`This profile already has ${MAX_SHARED_DEVICES_PER_PROFILE} active devices. Revoke an installation before joining.`);
          const existingProfileDevice = await env.USAGE_DB.prepare(`
            SELECT role FROM mt_shared_devices
            WHERE workspace_id = ? AND profile_id = ? AND revoked_at IS NULL
            ORDER BY created_at ASC LIMIT 1
          `).bind(invite.workspace_id, invite.profile_id).first();
          const inheritedRole = existingProfileDevice?.role === "owner" ? "owner" : "member";
          let wrappedKey;
          try { wrappedKey = JSON.parse(invite.wrapped_key); } catch { throw new Error("The invitation key package is damaged."); }
          const deviceToken = randomHex(32);
          const tokenHash = await sha256Hex(deviceToken);
          await env.USAGE_DB.prepare(`
            INSERT INTO mt_shared_devices (token_hash, workspace_id, device_id, profile_id, role, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
          `).bind(tokenHash, invite.workspace_id, deviceId, invite.profile_id, inheritedRole, now).run();
          return json({ ok: true, workspaceId: invite.workspace_id, profileId: invite.profile_id, profileName: invite.profile_name, deviceId, deviceToken, wrappedKey, role: inheritedRole, isAdditionalDevice: Number(profileCount?.n || 0) > 0 });
        } catch (error) {
          // Do not burn the one-time invitation if joining failed before a device was created.
          try { await env.USAGE_DB.prepare("UPDATE mt_shared_invites SET used_at = NULL WHERE invite_hash = ? AND used_at = ?").bind(await sha256Hex(String(body?.inviteToken || "")), now).run(); } catch {}
          return json({ ok: false, error: error?.message || "Could not join this shared space." }, 409);
        }
      }

      if (url.pathname === "/shared/devices" && request.method === "GET") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        const result = await env.USAGE_DB.prepare(`
          SELECT token_hash, device_id, profile_id, role, created_at
          FROM mt_shared_devices
          WHERE workspace_id = ? AND revoked_at IS NULL
          ORDER BY created_at ASC
        `).bind(device.workspace_id).all();
        const devices = (result?.results || []).map(row => ({
          deviceId: row.device_id,
          profileId: row.profile_id,
          role: row.role,
          createdAt: row.created_at,
          isCurrent: row.token_hash === device.token_hash
        }));
        return json({ ok: true, devices, limits: { perProfile: MAX_SHARED_DEVICES_PER_PROFILE, perWorkspace: MAX_SHARED_DEVICES_PER_WORKSPACE } });
      }

      if (url.pathname === "/shared/device/revoke" && request.method === "POST") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const targetDeviceId = String(body?.deviceId || "");
        if (!validSharedId(targetDeviceId)) return json({ ok: false, error: "Device identifier is invalid." }, 400);
        const target = await env.USAGE_DB.prepare(`
          SELECT token_hash, profile_id, role FROM mt_shared_devices
          WHERE workspace_id = ? AND device_id = ? AND revoked_at IS NULL
          LIMIT 1
        `).bind(device.workspace_id, targetDeviceId).first();
        if (!target) return json({ ok: false, error: "That device is no longer active." }, 404);
        if (target.token_hash === device.token_hash) return json({ ok: false, error: "You cannot revoke the installation you are currently using." }, 400);
        if (device.role !== "owner" && target.profile_id !== device.profile_id) {
          return json({ ok: false, error: "You can only revoke other installations belonging to your own profile." }, 403);
        }
        if (target.role === "owner") {
          const ownerCount = await env.USAGE_DB.prepare(`
            SELECT COUNT(*) AS n FROM mt_shared_devices
            WHERE workspace_id = ? AND role = 'owner' AND revoked_at IS NULL
          `).bind(device.workspace_id).first();
          if (Number(ownerCount?.n || 0) <= 1) return json({ ok: false, error: "The last owner installation cannot be revoked. Pair another owner installation first." }, 409);
        }
        const now = new Date().toISOString();
        const revoked = await env.USAGE_DB.prepare(`
          UPDATE mt_shared_devices SET revoked_at = ?
          WHERE token_hash = ? AND revoked_at IS NULL
        `).bind(now, target.token_hash).run();
        return json({ ok: true, revoked: Number(revoked?.meta?.changes || 0) });
      }

      if (url.pathname === "/shared/revoke-partner" && request.method === "POST") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        if (device.role !== "owner") return json({ ok: false, error: "Only the workspace owner can revoke the partner device." }, 403);
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const profileId = String(body?.profileId || "");
        if (!validSharedId(profileId) || profileId === device.profile_id) return json({ ok: false, error: "Partner profile identifier is invalid." }, 400);
        const now = new Date().toISOString();
        const result = await env.USAGE_DB.prepare(`
          UPDATE mt_shared_devices SET revoked_at = ?
          WHERE workspace_id = ? AND profile_id = ? AND role = 'member' AND revoked_at IS NULL
        `).bind(now, device.workspace_id, profileId).run();
        return json({ ok: true, revoked: Number(result?.meta?.changes || 0) });
      }

      if (url.pathname === "/shared/revision" && request.method === "GET") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        const row = await env.USAGE_DB.prepare(`SELECT revision, updated_at FROM mt_shared_spaces WHERE workspace_id = ?`).bind(device.workspace_id).first();
        if (!row) return json({ ok: false, error: "Shared space not found." }, 404);
        return json({ ok: true, revision: Number(row.revision || 0), updatedAt: row.updated_at || "" });
      }

      if (url.pathname === "/shared/state" && request.method === "GET") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        const row = await env.USAGE_DB.prepare(`SELECT revision, encrypted_snapshot, updated_at FROM mt_shared_spaces WHERE workspace_id = ?`).bind(device.workspace_id).first();
        if (!row) return json({ ok: false, error: "Shared space not found." }, 404);
        return json({ ok: true, workspaceId: device.workspace_id, profileId: device.profile_id, revision: Number(row.revision || 0), encryptedSnapshot: row.encrypted_snapshot || "", updatedAt: row.updated_at || "" });
      }

      if (url.pathname === "/shared/state" && request.method === "POST") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized for the shared space." }, 401);
        let body;
        try { body = await request.json(); } catch { return json({ ok: false, error: "Invalid JSON body." }, 400); }
        const expectedRevision = Number(body?.expectedRevision);
        const encryptedSnapshot = String(body?.encryptedSnapshot || "");
        if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) return json({ ok: false, error: "Snapshot revision is invalid." }, 400);
        if (!encryptedSnapshot || encryptedSnapshot.length > 1_750_000 || !/^[A-Za-z0-9_-]+$/.test(encryptedSnapshot)) {
          return json({ ok: false, error: "Encrypted workspace snapshot is empty or exceeds the 1.3 MiB safety limit." }, 413);
        }
        const now = new Date().toISOString();
        try {
          const result = await env.USAGE_DB.prepare(`
            UPDATE mt_shared_spaces
            SET encrypted_snapshot = ?, revision = revision + 1, updated_at = ?
            WHERE workspace_id = ? AND revision = ?
            RETURNING revision
          `).bind(encryptedSnapshot, now, device.workspace_id, expectedRevision).first();
          if (!result) {
            const current = await env.USAGE_DB.prepare("SELECT revision FROM mt_shared_spaces WHERE workspace_id = ?").bind(device.workspace_id).first();
            return json({ ok: false, conflict: true, revision: Number(current?.revision || 0), error: "The other device updated the shared space. Pull the latest changes and retry." }, 409);
          }
          return json({ ok: true, revision: Number(result.revision), updatedAt: now });
        } catch {
          return json({ ok: false, error: "Could not save the encrypted shared snapshot." }, 503);
        }
      }

      if (url.pathname === "/shared/leave" && request.method === "POST") {
        const device = await getSharedDevice(request, env.USAGE_DB);
        if (!device) return json({ ok: false, error: "This device is not authorized." }, 401);
        const now = new Date().toISOString();
        await env.USAGE_DB.prepare("UPDATE mt_shared_devices SET revoked_at = ? WHERE token_hash = ?").bind(now, device.token_hash).run();
        return json({ ok: true });
      }

      return json({ ok: false, error: "Unknown shared-workspace endpoint or method." }, 404);
    }

    // Backup endpoints accept and return opaque encrypted blobs only. The
    // browser encrypts the full MacroTrack backup before it reaches this Worker.
    if (url.pathname.startsWith("/backup/")) {
      if (!env.APP_TOKEN) return json({ ok: false, error: "Worker access secret is not configured." }, 503);
      if (!env.BACKUPS) return json({ ok: false, error: "R2 binding BACKUPS is not configured." }, 503);
      const suppliedToken = bearerToken(request);
      let backupAuthorized = Boolean(env.APP_TOKEN && safeEqual(suppliedToken, env.APP_TOKEN));
      // Paired owner-profile installations can use their own revocable device token
      // to reach the shared, client-encrypted backup vault. Member devices cannot.
      if (!backupAuthorized && env.USAGE_DB && /^[a-f0-9]{64}$/i.test(suppliedToken)) {
        try {
          const device = await getSharedDevice(request, env.USAGE_DB);
          backupAuthorized = Boolean(device && device.role === "owner");
        } catch {
          backupAuthorized = false;
        }
      }
      if (!backupAuthorized) {
        return json({ ok: false, error: "Access code not accepted. Cloud backups require the private APP_TOKEN or an active owner-profile device token." }, 401);
      }

      if (url.pathname === "/backup/usage" && request.method === "GET") {
        if (!env.USAGE_DB) return json({ ok: false, error: "D1 usage meter binding USAGE_DB is not configured." }, 503);
        try {
          const { cutoff } = getR2UsageWindow();
          const usage = await readR2Usage(env.USAGE_DB, cutoff);
          return json({ ok: true, usage, storageLimits: {
            maxBackupBytes: MAX_BACKUP_BYTES,
            maxRetainedBackups: MAX_BACKUPS_RETAINED,
            maxRetainedBytes: MAX_BACKUP_STORAGE_BYTES
          }});
        } catch {
          return json({ ok: false, error: "Could not read the R2 usage meter. Check the D1 schema." }, 503);
        }
      }

      if (url.pathname === "/backup/upload" && request.method === "POST") {
        const declaredLength = Number(request.headers.get("Content-Length") || 0);
        if (declaredLength > MAX_BACKUP_BYTES) {
          return json({ ok: false, error: "Backup exceeds the 2 MiB per-backup limit." }, 413);
        }
        let bytes;
        try { bytes = await request.arrayBuffer(); }
        catch { return json({ ok: false, error: "Could not read backup data." }, 400); }
        if (!bytes.byteLength || bytes.byteLength > MAX_BACKUP_BYTES) {
          return json({ ok: false, error: "Backup must be between 1 byte and 2 MiB." }, 413);
        }
        if (!env.USAGE_DB) return json({ ok: false, error: "D1 usage meter binding USAGE_DB is not configured. R2 upload blocked." }, 503);
        // A backup upload performs PutObject (Class A) plus one ListObjects
        // call for retention (Class A). Reserve both before touching R2.
        const reservation = await reserveR2Usage(env.USAGE_DB, 2, 0);
        if (!reservation.ok) return json({ ok: false, error: reservation.error, usage: reservation.usage }, reservation.status);

        const key = BACKUP_PREFIX + Date.now() + "-" + crypto.randomUUID() + ".mtbackup";
        const createdAt = new Date().toISOString();
        try {
          await env.BACKUPS.put(key, bytes, {
            httpMetadata: { contentType: "application/octet-stream", cacheControl: "no-store" },
            customMetadata: { createdAt, encrypted: "true", format: "macrotrack-encrypted-backup" }
          });
          const listed = await env.BACKUPS.list({ prefix: BACKUP_PREFIX, limit: 1000 });
          const objects = [...(listed.objects || [])].sort((a, b) => {
            const at = a.uploaded instanceof Date ? a.uploaded.getTime() : Date.parse(a.uploaded || 0);
            const bt = b.uploaded instanceof Date ? b.uploaded.getTime() : Date.parse(b.uploaded || 0);
            return bt - at;
          });
          let totalBytes = objects.reduce((sum, object) => sum + (Number(object.size) || 0), 0);
          const remove = [];
          for (let i = objects.length - 1; i >= 0 && (objects.length - remove.length > MAX_BACKUPS_RETAINED || totalBytes > MAX_BACKUP_STORAGE_BYTES); i--) {
            const object = objects[i];
            if (object.key === key) continue;
            remove.push(object.key);
            totalBytes -= Number(object.size) || 0;
          }
          if (remove.length) await env.BACKUPS.delete(remove);
          return json({ ok: true, id: key, createdAt, size: bytes.byteLength, retained: Math.min(objects.length, MAX_BACKUPS_RETAINED) });
        } catch (error) {
          // If retention cleanup fails, the new snapshot may still exist. Report
          // failure so the app keeps its local copy and can retry/list backups.
          return json({ ok: false, error: "Backup storage operation failed. Your local data has not been changed." }, 502);
        }
      }

      if (url.pathname === "/backup/list" && request.method === "GET") {
        if (!env.USAGE_DB) return json({ ok: false, error: "D1 usage meter binding USAGE_DB is not configured. Backup listing blocked." }, 503);
        const reservation = await reserveR2Usage(env.USAGE_DB, 1, 0);
        if (!reservation.ok) return json({ ok: false, error: reservation.error, usage: reservation.usage }, reservation.status);
        try {
          const listed = await env.BACKUPS.list({ prefix: BACKUP_PREFIX, limit: 1000 });
          const backups = (listed.objects || []).map(object => ({
            id: object.key,
            createdAt: object.customMetadata?.createdAt || (object.uploaded ? new Date(object.uploaded).toISOString() : ""),
            size: Number(object.size) || 0
          })).sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0));
          return json({ ok: true, backups, limits: { maxBackupBytes: MAX_BACKUP_BYTES, maxRetainedBackups: MAX_BACKUPS_RETAINED, maxRetainedBytes: MAX_BACKUP_STORAGE_BYTES } });
        } catch {
          return json({ ok: false, error: "Could not list cloud backups." }, 502);
        }
      }

      if (url.pathname === "/backup/download" && request.method === "GET") {
        const key = url.searchParams.get("id") || "";
        if (!/^macrotrack-backups\/\d{13}-[0-9a-f-]{36}\.mtbackup$/i.test(key)) return json({ ok: false, error: "Invalid backup identifier." }, 400);
        if (!env.USAGE_DB) return json({ ok: false, error: "D1 usage meter binding USAGE_DB is not configured. Backup download blocked." }, 503);
        const reservation = await reserveR2Usage(env.USAGE_DB, 0, 1);
        if (!reservation.ok) return json({ ok: false, error: reservation.error, usage: reservation.usage }, reservation.status);
        try {
          const object = await env.BACKUPS.get(key);
          if (!object) return json({ ok: false, error: "Backup not found." }, 404);
          return new Response(object.body, { status: 200, headers: {
            "Content-Type": "application/octet-stream",
            "Cache-Control": "no-store",
            "Content-Length": String(object.size),
            "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
            "Vary": "Origin"
          }});
        } catch {
          return json({ ok: false, error: "Could not download this backup." }, 502);
        }
      }

      if (url.pathname === "/backup/delete" && request.method === "DELETE") {
        const key = url.searchParams.get("id") || "";
        if (!/^macrotrack-backups\/\d{13}-[0-9a-f-]{36}\.mtbackup$/i.test(key)) return json({ ok: false, error: "Invalid backup identifier." }, 400);
        try {
          await env.BACKUPS.delete(key);
          return json({ ok: true });
        } catch {
          return json({ ok: false, error: "Could not delete this backup." }, 502);
        }
      }

      return json({ ok: false, error: "Unknown backup endpoint or method." }, 404);
    }

    if (request.method !== "POST" || url.pathname !== "/extract") {
      return json({ ok: false, error: "Use POST /extract or a supported /backup endpoint." }, 405);
    }
    if (!env.GEMINI_API_KEY) {
      return json({ ok: false, error: "Gemini API secret is not configured." }, 503);
    }

    const suppliedToken = bearerToken(request);
    let authorized = Boolean(env.APP_TOKEN && safeEqual(suppliedToken, env.APP_TOKEN));
    if (!authorized && env.USAGE_DB && /^[a-f0-9]{64}$/i.test(suppliedToken)) {
      try { authorized = Boolean(await getSharedDevice(request, env.USAGE_DB)); }
      catch { authorized = false; }
    }
    if (!authorized) return json({ ok: false, error: "Access code not accepted. Join the shared space or enter the private app access code." }, 401);

    const ip = getClientIp(request);
    if (rateLimited(ip)) return json({ ok: false, error: "Temporary request limit reached. Try again later." }, 429);

    const contentLength = Number(request.headers.get("Content-Length") || 0);
    if (contentLength > 2_500_000) return json({ ok: false, error: "Image request is too large. Try a closer crop." }, 413);

    let body;
    try { body = await request.json(); }
    catch { return json({ ok: false, error: "Request body must be valid JSON." }, 400); }

    const imageBase64 = body?.imageBase64;
    const mimeType = body?.mimeType;
    if (typeof imageBase64 !== "string" || imageBase64.length < 100 || imageBase64.length > MAX_IMAGE_BASE64_CHARS) {
      return json({ ok: false, error: "Image data is missing or too large." }, 400);
    }
    if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
      return json({ ok: false, error: "Supported image types are JPEG, PNG, and WebP." }, 415);
    }
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(imageBase64)) {
      return json({ ok: false, error: "Image data encoding is invalid." }, 400);
    }

    const prompt = [
      "You extract nutrition information from either (1) a photo of a food-package nutrition declaration or (2) a screenshot/photo of a written nutrition summary, search result, AI response, table, or bulleted list. Both source types are valid; do not require a printed package label.",
      "For a package label, locate the actual nutrition declaration. It may appear at the very bottom of a dense ingredients block, after ingredients and allergen warnings. Do not mistake ingredient text for nutrition values.",
      "For a written summary or screenshot, read the visible headings, tables, bullets, approximate values, and numeric ranges as nutrition data. A leading tilde (~), approximately, about, or similar means the displayed single number is an estimate; use that number as-is.",
      "When a nutrient is expressed as a range (for example 189–246 kcal, 9.6–11.8 g, or 0.75–0.94 g), calculate the arithmetic midpoint of its two endpoints and return that one value. Calculate each nutrient midpoint independently. Never concatenate the endpoints or return the range itself. Keep up to four decimal places when needed, use a period as the decimal separator, and omit units from numeric fields.",
      "When a nutrient is shown as one estimate without a range (for example ~218 kcal or about 11.3 g), use the displayed number unchanged. Do not create a range, average unrelated foods, or infer a missing nutrient. Do not mark a clear approximate value as uncertain solely because it is approximate or was averaged from a range.",
      "If the image contains multiple foods, product variants, or comparison sections, identify the main food from the most specific heading and use its primary nutrition block. Do not combine values from different variants or from a secondary comparison/example-serving block. Prefer a clearly identified per-100-g or per-100-ml set when one is provided; otherwise use the main item's stated serving or package basis.",
      "Set food_name to the visible product name. In a written summary without a package name, use the main food/product named in the heading or the most specific matching section. Do not use the search engine name or source website as the food name.",
      "Read Dutch, French, German, and English headings. Common equivalents include: gemiddelde voedingswaarde / valeurs nutritionnelles moyennes / durchschnittliche Nährwerte; energie / énergie / Energie; vetten / matières grasses / Fett; waarvan verzadigde vetzuren / acides gras saturés / davon gesättigte Fettsäuren; koolhydraten / glucides / Kohlenhydrate; waarvan suikers / sucres / davon Zucker; voedingsvezels / fibres alimentaires / Ballaststoffe; eiwitten / protéines / Eiweiß; zout / sel / Salz.",
      "Identify the reference basis. If the selected declaration or summary explicitly says per 100 g, per 100g, or equivalent, set nutrition_basis to per_100g, serving_description to 100 g, and serving_weight_g to 100. If it says per 100 ml, set per_100ml. If it is per portion/serving, set per_serving and read the serving amount and mass. If it is per package, set per_package. If no reference basis is legible, use unknown. Never guess a basis.",
      "When the energy row gives both kJ and kcal, extract the kcal value. For example, 621 kJ / 148 kcal means calories_kcal is 148, not 621.",
      "European labels often report salt rather than sodium. Put the salt amount in salt_g and leave sodium_mg empty unless sodium itself is explicitly provided. If a summary explicitly gives sodium in grams, convert that sodium estimate to milligrams. Never copy salt directly into sodium.",
      "CRITICAL SALT CHECK: Do not stop reading after protein. On many EU packages the nutrition values are printed as one continuous line with no line breaks, and salt is the final item after protein. Search the far right end of the complete nutrition declaration for zout, sel, Salz, or salt. A common exact pattern is 'eiwitten/protéines/Eiweiß: 4,9 g, zout/sel/Salz: 0,66 g'. When a salt entry is visible, populate BOTH salt_g with its numeric value (or range midpoint) and salt_label_entry with the exact visible salt entry. Read comma decimals as decimals. Only leave both fields empty if there is genuinely no legible salt entry.",
      "Before returning JSON, perform a final right-to-left check of the nutrition declaration specifically for the salt entry, including values that follow protein on the same line. Ignore salt mentions in the ingredients list; only use the salt value in the nutrition declaration. In written summaries, use the salt value from the selected main nutrition block.",
      "Read calories, protein, carbohydrates, total fat, saturated fat, polyunsaturated fat, monounsaturated fat, trans fat, cholesterol, sodium if explicitly provided, salt if provided, dietary fiber, total sugars, added sugars, potassium, vitamin A, vitamin C, calcium, and iron when present.",
      "For polyunsaturated fat, monounsaturated fat, and trans fat, capture grams only when each is separately provided; do not infer them from total fat.",
      "For vitamin A, vitamin C, calcium, and iron, return percent U.S. Daily Value (not the raw amount) in the *_percent_dv fields. Prefer a printed U.S. %DV. If only amounts are provided, use these U.S. Daily Values: vitamin A 900 mcg RAE, vitamin C 90 mg, calcium 1,300 mg, and iron 18 mg. Convert amount / U.S. Daily Value × 100. For vitamin A in IU, do not convert unless the vitamin A form is explicitly specified and the conversion is unambiguous; otherwise leave it empty.",
      "If a package label identifies the percentage as European NRV, RI, or VNR rather than U.S. %DV, convert it to U.S. %DV using EU reference amounts: vitamin A 800 mcg, vitamin C 80 mg, calcium 800 mg, and iron 14 mg. Prefer a clearly printed absolute amount when available and convert that amount using the U.S. Daily Values above.",
      "For every nutrient field, return one numeric string only, using a period as the decimal separator and no unit text. For ranges, return the midpoint, not either endpoint. For single estimates, return the number shown. Do not return explanatory text, a range, or a tilde in numeric fields.",
      "Read the net weight of the complete package into package_weight_g. If the nutrition declaration has both a per-100-g column and a clearly identified second column explicitly calculated for the complete container (for example the full 300-g bottle), package_weight_g may use that full-container amount. Do not use an ordinary suggested serving size or guess package weight.",
      "Read the total number of individual food pieces in the complete package into package_piece_count only when explicitly stated. Use the package total, not a serving count. If no clear package count is shown, return an empty string. Keep per-100-g nutrient values unchanged when the label gives them per 100 g.",
      "Ignore percentages unrelated to a nutrient amount, ingredient quantities, allergen warnings, preparation instructions, barcodes, and marketing claims. Do not use values from the ingredients list as nutrition values.",
      "If a value cannot be read with reasonable confidence, return an empty string and add the field name to uncertain_fields. Use '0' only when zero is explicitly shown. A clearly readable range midpoint or single approximate estimate is usable and should not be marked uncertain solely for being an estimate.",
      "If a label is bilingual or trilingual, use all languages to identify the same row but extract each nutrient only once. If multiple declarations appear, use the complete declaration with its reference basis. For a written summary with multiple candidate sections, use only the primary matching food's complete nutrition set.",
      "Set confidence to high, medium, or low based on legibility and completeness. Use medium when the selected values are explicitly estimates or ranges rather than label figures."
    ].join(" ");

    const geminiRequest = {
      model: MODEL,
      store: false,
      input: [
        { type: "text", text: prompt },
        { type: "image", data: imageBase64, mime_type: mimeType }
      ],
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: nutritionSchema
      }
    };

    let upstream;
    try {
      upstream = await fetch("https://generativelanguage.googleapis.com/v1beta/interactions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": env.GEMINI_API_KEY,
          "Api-Revision": "2026-05-20"
        },
        body: JSON.stringify(geminiRequest)
      });
    } catch {
      return json({ ok: false, error: "Could not reach Gemini. On-device OCR can be used instead." }, 502);
    }

    const upstreamPayload = await upstream.json().catch(() => ({}));
    if (!upstream.ok) {
      // Return sanitized status only; do not echo provider headers, keys, or request data.
      const message = upstream.status === 429 ? "Gemini free-tier rate limit reached." :
        upstream.status === 503 ? "Gemini is temporarily unavailable." :
        upstream.status === 400 ? "Gemini could not process this photo." :
        upstream.status === 403 ? "Gemini API key or project access was rejected." :
        `Gemini request failed (${upstream.status}).`;
      return json({ ok: false, error: message, providerStatus: upstream.status }, 502);
    }

    const outputText = getOutputText(upstreamPayload);
    if (!outputText) return json({ ok: false, error: "Gemini returned no text." }, 502);

    let extraction;
    try {
      const cleaned = outputText.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
      extraction = JSON.parse(cleaned);
    } catch {
      return json({ ok: false, error: "Gemini response was not valid nutrition JSON." }, 502);
    }

    // Normalize estimate strings before the app maps them to numeric fields.
    // This converts any model-returned range to its arithmetic midpoint and
    // keeps single approximate values as the displayed number.
    for (const field of NUTRIENT_ESTIMATE_FIELDS) {
      extraction[field] = normalizeNutritionField(field, extraction[field]);
    }

    // Prefer the numeric salt value from the exact transcribed salt entry when
    // available. Range transcriptions are midpoint-normalized by the parser.
    const recoveredSalt = parseSaltLabelEntry(extraction.salt_label_entry);
    if (recoveredSalt !== "") extraction.salt_g = recoveredSalt;

    return json({ ok: true, extraction }, 200);
  }
};
