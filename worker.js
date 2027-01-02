/**
 * Meetfeed Secure API - Cloudflare Worker
 * Connects the existing D1 database through env.MEETFEED_DB.
 *
 * Required Worker binding:
 *   D1 database binding name: MEETFEED_DB
 *
 * Required Worker variable:
 *   FIREBASE_PROJECT_ID = meetfeed-1fde1
 *
 * Firebase users must send:
 *   Authorization: Bearer <Firebase ID token>
 *
 * Admin-only routes require a Firebase custom claim: { "admin": true }.
 *
 * Combined D1 finance + Flutterwave TEST checkout Worker.
 * D1 is the single source of truth for payment rows and AI-credit purchases.
 * Only the AI 10-credit / US$5 package is priced. Cash wallet deposits,
 * transfers, withdrawals, boosts and advertising are not activated here.
 * Live Flutterwave keys are deliberately rejected by this test build.
 */

const FIREBASE_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

let cachedJwks = null;
let cachedJwksAt = 0;

function allowedOrigins(env) {
  return (env.APP_ORIGINS || "https://metfeed-github.pages.dev")
    .split(",").map(value => value.trim()).filter(Boolean);
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers
    }
  });
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };

  if (allowedOrigins(env).includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function base64UrlToBytes(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function decodeBase64UrlJson(value) {
  const bytes = base64UrlToBytes(value);
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function getFirebaseJwks() {
  const now = Date.now();
  if (cachedJwks && now - cachedJwksAt < 60 * 60 * 1000) {
    return cachedJwks;
  }

  const response = await fetch(FIREBASE_JWKS_URL);
  if (!response.ok) throw new Error("Could not load Firebase signing keys.");

  cachedJwks = await response.json();
  cachedJwksAt = now;
  return cachedJwks;
}

async function verifyFirebaseToken(request, projectId) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) {
    throw new Error("Please sign in to continue.");
  }

  const token = auth.slice(7).trim();
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid sign-in token.");

  const header = decodeBase64UrlJson(parts[0]);
  const claims = decodeBase64UrlJson(parts[1]);

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Unsupported sign-in token.");
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    claims.aud !== projectId ||
    claims.iss !== `https://securetoken.google.com/${projectId}` ||
    !claims.sub ||
    typeof claims.sub !== "string" ||
    claims.sub.length > 128 ||
    !claims.exp ||
    claims.exp <= now ||
    !claims.iat ||
    claims.iat > now + 60
  ) {
    throw new Error("Your sign-in session is invalid or expired.");
  }

  const jwks = await getFirebaseJwks();
  const jwk = (jwks.keys || []).find(key => key.kid === header.kid);
  if (!jwk) {
    cachedJwks = null;
    throw new Error("Could not verify your sign-in token. Please try again.");
  }

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    base64UrlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  if (!valid) throw new Error("Your sign-in token could not be verified.");
  return claims;
}

async function requireUser(request, env) {
  const projectId = env.FIREBASE_PROJECT_ID || "meetfeed-1fde1";
  return verifyFirebaseToken(request, projectId);
}

async function requireAdmin(request, env) {
  const claims = await requireUser(request, env);
  if (claims.admin !== true) {
    const error = new Error("Administrator access is required.");
    error.status = 403;
    throw error;
  }
  return claims;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    const error = new Error("Please send valid JSON.");
    error.status = 400;
    throw error;
  }
}

async function health(env) {
  if (!env.MEETFEED_DB) {
    return json({
      ok: false,
      database: "not_bound",
      message: "The MEETFEED_DB binding is missing."
    }, 500);
  }

  try {
    const result = await env.MEETFEED_DB.prepare("SELECT 1 AS connected").first();
    return json({
      ok: true,
      service: "Meetfeed Secure API",
      database: result && result.connected === 1 ? "connected" : "check_failed"
    });
  } catch (error) {
    return json({
      ok: false,
      database: "error",
      message: "The database check failed."
    }, 500);
  }
}

async function userFinance(claims, env) {
  const uid = claims.sub;

  const payments = await env.MEETFEED_DB.prepare(
    `SELECT id, service_type, amount_minor, currency, status, created_at
     FROM mf_payments WHERE user_uid = ?
     ORDER BY created_at DESC LIMIT 50`
  ).bind(uid).all();

  const earnings = await env.MEETFEED_DB.prepare(
    `SELECT id, amount_minor, currency, status, created_at
     FROM mf_creator_earnings WHERE creator_uid = ?
     ORDER BY created_at DESC LIMIT 50`
  ).bind(uid).all();

  const payouts = await env.MEETFEED_DB.prepare(
    `SELECT id, amount_minor, currency, status, created_at, paid_at
     FROM mf_creator_payouts WHERE creator_uid = ?
     ORDER BY created_at DESC LIMIT 50`
  ).bind(uid).all();

  return json({
    ok: true,
    payments: payments.results || [],
    creator_earnings: earnings.results || [],
    creator_payouts: payouts.results || []
  });
}

async function requestCreatorPayout(request, claims, env) {
  const body = await readJson(request);
  const amount = Number(body.amount_minor);
  const currency = String(body.currency || "").trim().toUpperCase();

  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return json({ ok: false, error: "Enter a valid payout amount in minor currency units." }, 400);
  }
  if (!/^[A-Z]{3}$/.test(currency)) {
    return json({ ok: false, error: "Enter a valid three-letter currency code." }, 400);
  }

  const payoutId = crypto.randomUUID();

  // Only earnings explicitly marked "available" can be withdrawn.
  // The INSERT ... SELECT performs the balance check in the database.
  const result = await env.MEETFEED_DB.prepare(
    `INSERT INTO mf_creator_payouts
       (id, creator_uid, amount_minor, currency, status, created_at)
     SELECT ?, ?, ?, ?, 'pending', CURRENT_TIMESTAMP
     WHERE
       COALESCE((
         SELECT SUM(amount_minor)
         FROM mf_creator_earnings
         WHERE creator_uid = ? AND currency = ? AND status = 'available'
       ), 0)
       -
       COALESCE((
         SELECT SUM(amount_minor)
         FROM mf_creator_payouts
         WHERE creator_uid = ? AND currency = ?
           AND status IN ('pending', 'processing', 'paid')
       ), 0) >= ?`
  ).bind(
    payoutId, claims.sub, amount, currency,
    claims.sub, currency, claims.sub, currency, amount
  ).run();

  if (!result.success || !result.meta || result.meta.changes !== 1) {
    return json({
      ok: false,
      error: "There is not enough available creator balance for this payout."
    }, 400);
  }

  return json({
    ok: true,
    message: "Payout request received. It is pending review and has not been paid.",
    payout_id: payoutId,
    status: "pending"
  }, 201);
}

async function adminSummary(env) {
  const [
    revenue,
    creator,
    payouts,
    expenses,
    paymentStates
  ] = await Promise.all([
    env.MEETFEED_DB.prepare(
      `SELECT currency, COALESCE(SUM(amount_minor), 0) AS total
       FROM mf_payments WHERE status = 'paid' GROUP BY currency`
    ).all(),
    env.MEETFEED_DB.prepare(
      `SELECT currency, status, COALESCE(SUM(amount_minor), 0) AS total
       FROM mf_creator_earnings GROUP BY currency, status`
    ).all(),
    env.MEETFEED_DB.prepare(
      `SELECT currency, status, COALESCE(SUM(amount_minor), 0) AS total
       FROM mf_creator_payouts GROUP BY currency, status`
    ).all(),
    env.MEETFEED_DB.prepare(
      `SELECT currency, COALESCE(SUM(amount_minor), 0) AS total
       FROM mf_business_expenses GROUP BY currency`
    ).all(),
    env.MEETFEED_DB.prepare(
      `SELECT status, COUNT(*) AS count
       FROM mf_payments GROUP BY status`
    ).all()
  ]);

  return json({
    ok: true,
    note: "Totals are grouped by currency; do not add different currencies together.",
    gross_revenue: revenue.results || [],
    creator_earnings: creator.results || [],
    creator_payouts: payouts.results || [],
    business_expenses: expenses.results || [],
    payment_counts_by_status: paymentStates.results || []
  });
}

async function addBusinessExpense(request, env) {
  const body = await readJson(request);
  const description = String(body.description || "").trim();
  const category = String(body.category || "").trim();
  const amount = Number(body.amount_minor);
  const currency = String(body.currency || "").trim().toUpperCase();
  const expenseDate = String(body.expense_date || "").trim();

  if (!description || description.length > 300) {
    return json({ ok: false, error: "Enter an expense description (maximum 300 characters)." }, 400);
  }
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return json({ ok: false, error: "Enter a valid expense amount in minor currency units." }, 400);
  }
  if (!/^[A-Z]{3}$/.test(currency)) {
    return json({ ok: false, error: "Enter a valid three-letter currency code." }, 400);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(expenseDate)) {
    return json({ ok: false, error: "Enter the expense date as YYYY-MM-DD." }, 400);
  }

  const id = crypto.randomUUID();
  await env.MEETFEED_DB.prepare(
    `INSERT INTO mf_business_expenses
       (id, description, category, amount_minor, currency, expense_date)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(id, description, category || null, amount, currency, expenseDate).run();

  return json({ ok: true, expense_id: id }, 201);
}


// ---- Flutterwave test-ready checkout + D1 AI-credit ledger -----------------
// D1 is the financial source of truth. Firebase remains the identity provider.
const MF_CATALOG = {
  ai_credits_10: { title: "10 Meetfeed AI credits", usd: 5, credits: 10, service: "ai_credits" }
};
const MF_COUNTRY_CURRENCY = { NG:"NGN", GH:"GHS", KE:"KES", UG:"UGX", RW:"RWF", TZ:"TZS", ZA:"ZAR", MW:"MWK", EG:"EGP", CM:"XAF", SN:"XOF", CI:"XOF", GB:"GBP", US:"USD", FR:"EUR", DE:"EUR", IT:"EUR", ES:"EUR", NL:"EUR", BE:"EUR", IE:"EUR", PT:"EUR" };
const MF_SUPPORTED_CURRENCIES = new Set(["NGN","USD","EUR","GBP","GHS","XAF","XOF","ZAR","MWK","KES","UGX","RWF","TZS","EGP"]);
let mfSchemaReady = false;

async function ensurePaymentSchema(env) {
  if (mfSchemaReady) return;
  await env.MEETFEED_DB.batch([
    env.MEETFEED_DB.prepare(`CREATE TABLE IF NOT EXISTS mf_ai_credit_ledger (
      id TEXT PRIMARY KEY, user_uid TEXT NOT NULL, payment_id TEXT NOT NULL UNIQUE,
      credits INTEGER NOT NULL CHECK (credits > 0), created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`),
    env.MEETFEED_DB.prepare(`CREATE INDEX IF NOT EXISTS idx_mf_ai_credit_user ON mf_ai_credit_ledger(user_uid, created_at)`)
  ]);
  mfSchemaReady = true;
}

function mfMinorDigits(currency) {
  try {
    return new Intl.NumberFormat("en", { style:"currency", currency }).resolvedOptions().maximumFractionDigits;
  } catch {
    throw new Error("Unsupported payment currency.");
  }
}

function mfToMinor(amount, currency) {
  return Math.ceil((Number(amount) - 1e-10) * (10 ** mfMinorDigits(currency)));
}

function mfFromMinor(amount, currency) {
  return Number(amount) / (10 ** mfMinorDigits(currency));
}

async function mfFxRate(currency) {
  if (currency === "USD") return 1;
  const response = await fetch("https://open.er-api.com/v6/latest/USD", { cf: { cacheTtl: 900 } });
  if (!response.ok) throw new Error("Currency conversion is temporarily unavailable. Please try again.");
  const data = await response.json();
  const rate = Number(data.rates?.[currency]);
  if (data.result !== "success" || !Number.isFinite(rate) || rate <= 0) {
    throw new Error(`Currency conversion for ${currency} is unavailable.`);
  }
  return rate;
}

async function mfFreshPaymentUser(request, env) {
  const claims = await requireUser(request, env);
  const now = Math.floor(Date.now() / 1000);
  if (!claims.auth_time || now - claims.auth_time > 300 || claims.auth_time > now + 30 || !claims.phone_number) {
    const error = new Error("For your safety, verify your linked phone number again before paying.");
    error.status = 401;
    throw error;
  }
  if (!claims.email) {
    const error = new Error("Add an email address to your Meetfeed account before paying.");
    error.status = 400;
    throw error;
  }
  return claims;
}

async function mfQuote(request, env) {
  await requireUser(request, env);
  const body = await readJson(request);
  const sku = String(body.sku || "ai_credits_10");
  const item = MF_CATALOG[sku];
  if (!item) return json({ ok:false, error:"This item has no approved price yet.", code:"PRICE_NOT_CONFIGURED" }, 400);
  const country = String(request.cf?.country || "NG").toUpperCase();
  const suggestedCurrency = MF_COUNTRY_CURRENCY[country] || "USD";
  const currency = String(body.currency || suggestedCurrency).toUpperCase();
  if (!MF_SUPPORTED_CURRENCIES.has(currency)) return json({ ok:false, error:"This currency is not enabled for Meetfeed checkout." }, 400);
  const rate = await mfFxRate(currency);
  const amount = Math.ceil((item.usd * rate - 1e-10) * (10 ** mfMinorDigits(currency))) / (10 ** mfMinorDigits(currency));
  return json({ ok:true, sku, title:item.title, usdBase:item.usd, country, suggestedCurrency, currency, amount, fxRate:rate, fxQuotedAt:new Date().toISOString() });
}

async function mfCreateCheckout(request, env) {
  await ensurePaymentSchema(env);
  const user = await mfFreshPaymentUser(request, env);
  if (!env.FLW_SECRET_KEY || !env.FLW_SECRET_KEY.startsWith("FLWSECK_TEST-")) {
    throw new Error("Only a Flutterwave TEST secret (FLWSECK_TEST-...) is accepted by this Worker.");
  }
  const body = await readJson(request);
  const sku = String(body.sku || "");
  const item = MF_CATALOG[sku];
  if (!item) return json({ ok:false, error:"This payment item has no approved price yet.", code:"PRICE_NOT_CONFIGURED" }, 400);
  const country = String(request.cf?.country || "NG").toUpperCase();
  const currency = String(body.currency || MF_COUNTRY_CURRENCY[country] || "USD").toUpperCase();
  if (!MF_SUPPORTED_CURRENCIES.has(currency)) return json({ ok:false, error:"This currency is not enabled for Meetfeed checkout." }, 400);
  const rate = await mfFxRate(currency);
  const digits = mfMinorDigits(currency);
  const amount = Math.ceil((item.usd * rate - 1e-10) * (10 ** digits)) / (10 ** digits);
  const amountMinor = mfToMinor(amount, currency);
  const txRef = `MF-${user.sub}-${crypto.randomUUID()}`;
  const metadata = JSON.stringify({ sku, title:item.title, credits:item.credits, usd_base:item.usd, fx_rate:rate, country, mode:"flutterwave_test_until_live_approved" });

  await env.MEETFEED_DB.prepare(
    `INSERT INTO mf_payments (id,user_uid,amount_minor,currency,status,provider,provider_reference,service_type,metadata_json)
     VALUES (?,?,?,?,'pending','flutterwave',NULL,?,?)`
  ).bind(txRef, user.sub, amountMinor, currency, item.service, metadata).run();

  const returnUrl = (env.APP_RETURN_URL || "https://metfeed-github.pages.dev").replace(/\/$/, "");
  const flw = await fetch("https://api.flutterwave.com/v3/payments", {
    method:"POST",
    headers:{ Authorization:`Bearer ${env.FLW_SECRET_KEY}`, "Content-Type":"application/json" },
    body:JSON.stringify({
      tx_ref:txRef,
      amount,
      currency,
      redirect_url:`${returnUrl}/?payment=return`,
      customer:{ email:user.email, phone_number:user.phone_number },
      customizations:{ title:"Meetfeed Payment Center", description:item.title },
      meta:{ uid:user.sub, sku, credits:item.credits }
    })
  });

  const result = await flw.json().catch(() => ({}));
  if (!flw.ok || result.status !== "success" || !result.data?.link) {
    await env.MEETFEED_DB.prepare(
      "UPDATE mf_payments SET status='checkout_error', updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'"
    ).bind(txRef).run();
    return json({ ok:false, error:result.message || "Flutterwave could not create checkout. Check test account currency settings." }, 502);
  }
  return json({ ok:true, checkoutUrl:result.data.link, txRef, amount, currency, usdBase:item.usd, fxRate:rate, title:item.title });
}

async function mfVerifyAndFulfill(env, txRef, transactionId, expectedUid = null) {
  await ensurePaymentSchema(env);
  if (!env.FLW_SECRET_KEY || !env.FLW_SECRET_KEY.startsWith("FLWSECK_TEST-")) {
    throw new Error("Only a Flutterwave TEST secret is accepted by this Worker.");
  }

  const payment = await env.MEETFEED_DB.prepare(
    "SELECT id,user_uid,amount_minor,currency,status,provider,service_type,metadata_json FROM mf_payments WHERE id=? LIMIT 1"
  ).bind(txRef).first();

  if (!payment) throw new Error("Payment reference was not found.");
  if (expectedUid && payment.user_uid !== expectedUid) {
    const e = new Error("This payment does not belong to your account.");
    e.status = 403;
    throw e;
  }
  if (payment.status === "paid") return { status:"successful", alreadyProcessed:true, txRef };

  const response = await fetch(
    `https://api.flutterwave.com/v3/transactions/${encodeURIComponent(String(transactionId))}/verify`,
    { headers:{ Authorization:`Bearer ${env.FLW_SECRET_KEY}` } }
  );
  const payload = await response.json().catch(() => ({}));
  const tx = payload.data;
  const expectedAmount = mfFromMinor(payment.amount_minor, payment.currency);

  if (!response.ok || !tx || tx.status !== "successful" || tx.tx_ref !== txRef || String(tx.currency).toUpperCase() !== payment.currency || Number(tx.amount) < expectedAmount) {
    throw new Error("Flutterwave has not confirmed the expected payment amount and currency. No credits were added.");
  }

  const meta = JSON.parse(payment.metadata_json || "{}");
  const item = MF_CATALOG[meta.sku];
  if (!item || payment.service_type !== "ai_credits" || Number(meta.credits) !== item.credits) {
    throw new Error("This payment has no approved fulfilment rule.");
  }

  const eventRef = `flutterwave:${String(tx.id)}`;
  const eventId = crypto.randomUUID();

  // D1 batch is transactional. Unique event_reference and payment_id plus
  // conditional INSERT ensure redirects/webhooks cannot credit twice.
  await env.MEETFEED_DB.batch([
    env.MEETFEED_DB.prepare(
      `INSERT OR IGNORE INTO mf_payment_events (id,provider,event_reference,event_type,processed)
       VALUES (?,'flutterwave',?,'payment_verified',0)`
    ).bind(eventId, eventRef),
    env.MEETFEED_DB.prepare(
      "UPDATE mf_payments SET status='paid',provider_reference=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status!='paid'"
    ).bind(String(tx.id), txRef),
    env.MEETFEED_DB.prepare(
      `INSERT OR IGNORE INTO mf_ai_credit_ledger (id,user_uid,payment_id,credits)
       SELECT ?,user_uid,id,? FROM mf_payments WHERE id=? AND status='paid'`
    ).bind(crypto.randomUUID(), item.credits, txRef),
    env.MEETFEED_DB.prepare(
      "UPDATE mf_payment_events SET processed=1 WHERE event_reference=?"
    ).bind(eventRef)
  ]);

  const ledger = await env.MEETFEED_DB.prepare(
    "SELECT credits FROM mf_ai_credit_ledger WHERE payment_id=?"
  ).bind(txRef).first();

  return {
    status:"successful",
    txRef,
    credits:Number(ledger?.credits || 0),
    alreadyProcessed:Number(ledger?.credits || 0) === 0
  };
}

async function mfVerifyRoute(request, env) {
  const claims = await requireUser(request, env);
  const body = await readJson(request);
  if (!body.txRef || !body.transactionId) {
    return json({ ok:false, error:"Missing payment reference or Flutterwave transaction ID." }, 400);
  }
  return json(await mfVerifyAndFulfill(env, String(body.txRef), String(body.transactionId), claims.sub));
}

async function mfWebhook(request, env) {
  const signature = request.headers.get("verif-hash");
  if (!env.FLW_WEBHOOK_SECRET_HASH || !signature || signature !== env.FLW_WEBHOOK_SECRET_HASH) {
    return json({ ok:false, error:"Invalid webhook signature." }, 401);
  }
  const body = await readJson(request);
  const data = body.data || {};
  if (data.id && data.tx_ref) {
    try {
      await mfVerifyAndFulfill(env, String(data.tx_ref), String(data.id));
    } catch (error) {
      return json({ received:true, processed:false, message:error.message }, 200);
    }
  }
  return json({ received:true, processed:true });
}

async function mfPaymentAccount(request, env) {
  await ensurePaymentSchema(env);
  const claims = await requireUser(request, env);
  const [credit, payments, earnings, payouts] = await Promise.all([
    env.MEETFEED_DB.prepare(
      "SELECT COALESCE(SUM(credits),0) AS credits FROM mf_ai_credit_ledger WHERE user_uid=?"
    ).bind(claims.sub).first(),
    env.MEETFEED_DB.prepare(
      "SELECT id,amount_minor,currency,status,service_type,created_at,metadata_json FROM mf_payments WHERE user_uid=? ORDER BY created_at DESC LIMIT 50"
    ).bind(claims.sub).all(),
    env.MEETFEED_DB.prepare(
      "SELECT currency,COALESCE(SUM(amount_minor),0) AS total FROM mf_creator_earnings WHERE creator_uid=? AND status='available' GROUP BY currency ORDER BY total DESC LIMIT 1"
    ).bind(claims.sub).first(),
    env.MEETFEED_DB.prepare(
      "SELECT currency,COALESCE(SUM(amount_minor),0) AS total FROM mf_creator_payouts WHERE creator_uid=? AND status IN ('pending','processing') GROUP BY currency ORDER BY total DESC LIMIT 1"
    ).bind(claims.sub).first()
  ]);

  const transactions = (payments.results || []).map(row => {
    let meta = {};
    try {
      meta = JSON.parse(row.metadata_json || "{}");
    } catch {}
    return {
      txRef:row.id,
      sku:meta.sku || row.service_type,
      title:meta.title || "Meetfeed payment",
      amount:mfFromMinor(row.amount_minor,row.currency),
      currency:row.currency,
      status:row.status,
      createdAt:row.created_at
    };
  });

  const currency = earnings?.currency || payouts?.currency || "NGN";
  return json({
    credits:Number(credit?.credits || 0),
    totalPurchased:Number(credit?.credits || 0),
    walletBalance:0,
    pendingBalance:payouts?.currency===currency ? mfFromMinor(payouts.total,currency) : 0,
    totalEarnings:earnings?.currency===currency ? mfFromMinor(earnings.total,currency) : 0,
    currency,
    transactions
  });
}


// ---- NGN Market read-only market data integration --------------------------
// The API key is stored only as the Cloudflare Worker secret:
// NGNMARKET_API_KEY. Never expose it to browser code.
async function ngnMarketGet(env, endpoint, cacheTtl) {
  const apiKey = env.NGNMARKET_API_KEY;
  if (!apiKey) {
    return json({ ok:false, error:"NGN Market API key is not configured." }, 503);
  }

  const upstream = await fetch(`https://api.ngnmarket.com/v1${endpoint}`, {
    method:"GET",
    headers:{
      Authorization:`Bearer ${apiKey}`,
      Accept:"application/json"
    },
    cf:{ cacheTtl }
  });
  const payload = await upstream.json().catch(() => null);

  if (!upstream.ok || !payload || payload.success !== true) {
    const status = [401, 403, 429].includes(upstream.status) ? upstream.status : 502;
    const message = upstream.status === 401
      ? "NGN Market rejected the API key. Check the Cloudflare secret."
      : upstream.status === 403
        ? "This NGN Market endpoint is not available on the current API plan or key restrictions."
        : upstream.status === 429
          ? "NGN Market API quota or rate limit reached. Please try again later."
          : "NGN Market data is temporarily unavailable.";
    return json({
      ok:false,
      error:message,
      provider_status:upstream.status,
      provider_code:payload?.error?.code || null
    }, status);
  }

  return json({
    ok:true,
    data:payload.data,
    meta:payload.meta || null,
    source:"NGN Market",
    retrieved_at:new Date().toISOString()
  });
}

async function ngnMarketCompanies(request, env) {
  const url = new URL(request.url);
  const page = Number(url.searchParams.get("page") || 1);
  const limit = Number(url.searchParams.get("limit") || 50);
  if (!Number.isInteger(page) || page < 1 || page > 1000 ||
      !Number.isInteger(limit) || limit < 1 || limit > 100) {
    return json({ ok:false, error:"Use page 1–1000 and limit 1–100." }, 400);
  }

  const params = new URLSearchParams({ page:String(page), limit:String(limit) });
  const search = (url.searchParams.get("search") || "").trim().slice(0, 60);
  const sector = (url.searchParams.get("sector") || "").trim().slice(0, 80);
  const allowedSort = new Set([
    "symbol","company_name","sector","current_price","market_cap","volume",
    "price_change_percent","shares_outstanding","change_7d_percent","change_52w_percent"
  ]);
  const sort = url.searchParams.get("sort") || "market_cap";
  const order = (url.searchParams.get("order") || "desc").toLowerCase();
  if (!allowedSort.has(sort) || !["asc","desc"].includes(order)) {
    return json({ ok:false, error:"Invalid stock-list sorting option." }, 400);
  }
  if (search) params.set("search", search);
  if (sector) params.set("sector", sector);
  params.set("sort", sort);
  params.set("order", order);

  return ngnMarketGet(env, `/companies?${params.toString()}`, 900);
}


// ---- Meetfeed universal AI assistant (separate from Creative Studio credits) ----
const MF_AI_DAILY_LIMIT = 20;
async function mfAiChat(request, env) {
  const user = await requireUser(request, env);
  if (!env.OPENAI_API_KEY) throw new Error("Meetfeed AI is not configured yet.");
  const body = await readJson(request);
  const messages = Array.isArray(body.messages) ? body.messages.slice(-12) : [];
  if (!messages.length || messages[messages.length - 1]?.role !== "user") {
    return json({ ok:false, error:"Send a message to start the conversation." }, 400);
  }
  const safeMessages = [];
  for (const item of messages) {
    if (!item || !["user","assistant"].includes(item.role) || typeof item.content !== "string") continue;
    const content = item.content.trim().slice(0, 4000);
    if (content) safeMessages.push({ role:item.role, content });
  }
  if (!safeMessages.length || safeMessages[safeMessages.length - 1].role !== "user") {
    return json({ ok:false, error:"Your message could not be read. Please try again." }, 400);
  }
  await env.MEETFEED_DB.prepare(`CREATE TABLE IF NOT EXISTS mf_ai_daily_usage (
    user_uid TEXT NOT NULL, usage_day TEXT NOT NULL, messages_used INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_uid, usage_day)
  )`).run();
  const day = new Date().toISOString().slice(0,10);
  const usage = await env.MEETFEED_DB.prepare(
    `INSERT INTO mf_ai_daily_usage(user_uid,usage_day,messages_used)
     VALUES(?,?,1)
     ON CONFLICT(user_uid,usage_day) DO UPDATE SET
       messages_used=messages_used+1, updated_at=CURRENT_TIMESTAMP
     WHERE messages_used < ?
     RETURNING messages_used`
  ).bind(user.sub, day, MF_AI_DAILY_LIMIT).first();
  if (!usage) {
    const current = await env.MEETFEED_DB.prepare(
      "SELECT messages_used FROM mf_ai_daily_usage WHERE user_uid=? AND usage_day=?"
    ).bind(user.sub, day).first();
    return json({ ok:false, code:"DAILY_LIMIT", error:"You have used today's free AI chat allowance. Please come back tomorrow.", used:Number(current?.messages_used || MF_AI_DAILY_LIMIT), limit:MF_AI_DAILY_LIMIT }, 429);
  }
  const response = await fetch("https://api.openai.com/v1/chat/completions", {
    method:"POST",
    headers:{ Authorization:`Bearer ${env.OPENAI_API_KEY}`, "Content-Type":"application/json" },
    body:JSON.stringify({
      model:"gpt-4.1-mini",
      max_tokens:900,
      messages:[
        { role:"system", content:"You are Meetfeed AI, the helpful assistant inside the Meetfeed social app. Be friendly, clear, concise, and practical. Help with Meetfeed features, writing, learning, planning, and general questions. Never claim to perform actions you cannot perform. Do not claim to place trades, move money, make payments, change account settings, or access private user data. Meetfeed general AI chat is a free daily service and is completely separate from paid Creative Studio design-generation credits. Never ask for or reveal passwords, OTPs, API keys, or payment secrets." },
        ...safeMessages
      ]
    })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    console.error("Meetfeed AI provider error:", response.status, result?.error?.type || "");
    const message = response.status === 429
      ? "Meetfeed AI is busy right now. Please wait a moment and try again."
      : "Meetfeed AI could not answer just now. Please try again.";
    return json({ ok:false, error:message, used:Number(usage.messages_used), limit:MF_AI_DAILY_LIMIT }, 502);
  }
  const answer = result.choices?.[0]?.message?.content?.trim();
  if (!answer) return json({ ok:false, error:"Meetfeed AI returned an empty answer. Please try again.", used:Number(usage.messages_used), limit:MF_AI_DAILY_LIMIT }, 502);
  return json({ ok:true, answer, used:Number(usage.messages_used), remaining:Math.max(0,MF_AI_DAILY_LIMIT-Number(usage.messages_used)), limit:MF_AI_DAILY_LIMIT });
}


async function mfTurnIceServers(request, env) {
  await requireUser(request, env);
  const domain = String(env.METERED_APP_DOMAIN || "").trim().replace(/^https?:\/\//i, "").replace(/\/$/, "");
  const apiKey = String(env.METERED_TURN_API_KEY || "").trim();
  if (!domain || !apiKey || !/^[a-z0-9.-]+$/i.test(domain)) {
    const error = new Error("Meetfeed calling relay is not configured.");
    error.status = 503;
    throw error;
  }
  const endpoint = `https://${domain}/api/v1/turn/credentials?apiKey=${encodeURIComponent(apiKey)}`;
  const upstream = await fetch(endpoint, { method: "GET", headers: { "Accept": "application/json" } });
  if (!upstream.ok) {
    const error = new Error("Meetfeed could not retrieve call relay settings.");
    error.status = 502;
    throw error;
  }
  const payload = await upstream.json();
  const iceServers = Array.isArray(payload) ? payload : payload?.iceServers;
  if (!Array.isArray(iceServers) || !iceServers.length) {
    const error = new Error("The call relay provider returned no ICE servers.");
    error.status = 502;
    throw error;
  }
  return json({ ok: true, iceServers });
}


/* ===== Meetfeed Web Push / FCM HTTP v1 ===== */
let mfPushAccessToken = "";
let mfPushAccessTokenExpiry = 0;
function mfB64Url(value){
  const bytes = value instanceof Uint8Array ? value : new TextEncoder().encode(String(value));
  let binary = "";
  for (let i=0;i<bytes.length;i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/=/g,"").replace(/\\+/g,"-").replace(/\\//g,"_");
}
function mfPemBytes(pem){
  const body=String(pem||"").replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\\s/g,"");
  const raw=atob(body);
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function mfPushServiceAccount(env){
  let account;
  try{account=JSON.parse(env.FIREBASE_SERVICE_ACCOUNT||"");}catch(_){throw new Error("Meetfeed push service credentials are not configured.");}
  if(!account?.client_email||!account?.private_key)throw new Error("Meetfeed push service credentials are incomplete.");
  return account;
}
async function mfPushGoogleAccessToken(env){
  if(mfPushAccessToken&&Date.now()<mfPushAccessTokenExpiry-60000)return mfPushAccessToken;
  const account=await mfPushServiceAccount(env),now=Math.floor(Date.now()/1000);
  const header=mfB64Url(JSON.stringify({alg:"RS256",typ:"JWT"}));
  const claims=mfB64Url(JSON.stringify({iss:account.client_email,scope:"https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging",aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600}));
  const unsigned=header+"."+claims;
  const key=await crypto.subtle.importKey("pkcs8",mfPemBytes(account.private_key),{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  const signature=new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,new TextEncoder().encode(unsigned)));
  const assertion=unsigned+"."+mfB64Url(signature);
  const response=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion="+encodeURIComponent(assertion)});
  const data=await response.json().catch(()=>({}));
  if(!response.ok||!data.access_token)throw new Error("Meetfeed could not authenticate its push service.");
  mfPushAccessToken=data.access_token;mfPushAccessTokenExpiry=Date.now()+Number(data.expires_in||3600)*1000;
  return mfPushAccessToken;
}
async function mfPushFirestore(env,path,options={}){
  const projectId=env.FIREBASE_PROJECT_ID||"meetfeed-1fde1";
  const token=await mfPushGoogleAccessToken(env);
  const response=await fetch("https://firestore.googleapis.com/v1/projects/"+encodeURIComponent(projectId)+"/databases/(default)/documents/"+path,{...options,headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json",...(options.headers||{})}});
  const data=await response.json().catch(()=>({}));
  if(!response.ok){const error=new Error("Meetfeed could not access push notification records.");error.status=response.status===404?404:502;throw error;}
  return data;
}
async function mfPushHash(value){
  const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value)));
  return [...digest].map(x=>x.toString(16).padStart(2,"0")).join("").slice(0,48);
}
async function mfPushRegister(request,env){
  const claims=await requireUser(request,env),body=await readJson(request);
  const token=String(body.token||"").trim();
  if(token.length<40||token.length>4096)throw Object.assign(new Error("The browser notification token is invalid."),{status:400});
  const id=await mfPushHash(token);
  await mfPushFirestore(env,"users/"+encodeURIComponent(claims.sub)+"/pushTokens/"+id,{method:"PATCH",body:JSON.stringify({fields:{token:{stringValue:token},updatedAt:{timestampValue:new Date().toISOString()}}})});
  return json({ok:true,registered:true});
}
async function mfPushSendMessage(request,env){
  const claims=await requireUser(request,env),body=await readJson(request);
  const chatId=String(body.chatId||"").trim(),messageId=String(body.messageId||"").trim();
  if(!/^[A-Za-z0-9_-]{1,160}$/.test(chatId)||!/^[A-Za-z0-9_-]{1,160}$/.test(messageId))throw Object.assign(new Error("The chat message reference is invalid."),{status:400});
  const chat=await mfPushFirestore(env,"chats/"+encodeURIComponent(chatId));
  const message=await mfPushFirestore(env,"chats/"+encodeURIComponent(chatId)+"/messages/"+encodeURIComponent(messageId));
  const fields=chat.fields||{},m=message.fields||{};
  const participants=(fields.participantUids?.arrayValue?.values||[]).map(x=>x.stringValue).filter(Boolean);
  const sender=m.senderUid?.stringValue||"";
  if(!participants.includes(claims.sub)||sender!==claims.sub)throw Object.assign(new Error("You cannot send a notification for this chat message."),{status:403});
  const recipient=participants.find(uid=>uid!==claims.sub);
  if(!recipient) return json({ok:true,sent:0});
  const token=await mfPushGoogleAccessToken(env),projectId=env.FIREBASE_PROJECT_ID||"meetfeed-1fde1";
  const queryUrl="https://firestore.googleapis.com/v1/projects/"+encodeURIComponent(projectId)+"/databases/(default)/documents/users/"+encodeURIComponent(recipient)+":runQuery";
  const queryResponse=await fetch(queryUrl,{method:"POST",headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({structuredQuery:{from:[{collectionId:"pushTokens"}]}})});
  const rows=await queryResponse.json().catch(()=>[]);
  if(!queryResponse.ok)throw new Error("Meetfeed could not find the recipient's notification devices.");
  const tokens=(Array.isArray(rows)?rows:[]).map(row=>row.document?.fields?.token?.stringValue).filter(Boolean);
  if(!tokens.length)return json({ok:true,sent:0});
  const senderName=String(m.senderName?.stringValue||"Meetfeed message").slice(0,80);
  const rawText=String(m.text?.stringValue||"");
  const preview=(rawText||"Sent you an attachment").slice(0,180);
  const appOrigin=(allowedOrigins(env)[0]||"https://metfeed-github.pages.dev").replace(/\\/$/,"");
  const link=appOrigin+"/?mfChatId="+encodeURIComponent(chatId);
  let sent=0;
  for(const deviceToken of tokens){
    const fcm=await fetch("https://fcm.googleapis.com/v1/projects/"+encodeURIComponent(projectId)+"/messages:send",{method:"POST",headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({message:{token:deviceToken,notification:{title:senderName,body:preview},data:{chatId,messageId,senderUid:claims.sub},webpush:{fcmOptions:{link},notification:{title:senderName,body:preview,tag:"meetfeed-chat-"+chatId,renotify:true}}}})});
    if(fcm.ok)sent++;
  }
  return json({ok:true,sent});
}

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    let response;
    try {
      if (request.method === "GET" && (path === "/" || path === "/health")) {
        response = await health(env);
      } else if (request.method === "GET" && path === "/api/calls/ice-servers") {
        response = await mfTurnIceServers(request, env);
      } else if (request.method === "POST" && path === "/api/push/register") {
        response = await mfPushRegister(request, env);
      } else if (request.method === "POST" && path === "/api/push/message") {
        response = await mfPushSendMessage(request, env);
      } else if (request.method === "POST" && path === "/v1/ai/chat") {
        response = await mfAiChat(request, env);
      } else if (request.method === "GET" && path === "/v1/payment/account") {
        response = await mfPaymentAccount(request, env);
      } else if (request.method === "POST" && path === "/v1/payment/quote") {
        response = await mfQuote(request, env);
      } else if (request.method === "POST" && path === "/v1/payment/create") {
        response = await mfCreateCheckout(request, env);
      } else if (request.method === "POST" && path === "/v1/payment/verify") {
        response = await mfVerifyRoute(request, env);
      } else if (request.method === "POST" && path === "/v1/flutterwave/webhook") {
        response = await mfWebhook(request, env);
      } else if (request.method === "GET" && path === "/api/market/snapshot") {
        await requireUser(request, env);
        response = await ngnMarketGet(env, "/market/snapshot", 900);
      } else if (request.method === "GET" && path === "/api/market/stocks") {
        await requireUser(request, env);
        response = await ngnMarketCompanies(request, env);
      } else if (request.method === "GET" && path === "/api/market/forex") {
        await requireUser(request, env);
        response = await ngnMarketGet(env, "/forex/current", 3600);
      } else if (request.method === "GET" && path === "/api/me/finance") {
        const claims = await requireUser(request, env);
        response = await userFinance(claims, env);
      } else if (request.method === "POST" && path === "/api/creator/payouts") {
        const claims = await requireUser(request, env);
        response = await requestCreatorPayout(request, claims, env);
      } else if (request.method === "GET" && path === "/api/admin/finance") {
        await requireAdmin(request, env);
        response = await adminSummary(env);
      } else if (request.method === "POST" && path === "/api/admin/expenses") {
        await requireAdmin(request, env);
        response = await addBusinessExpense(request, env);
      } else {
        response = json({ ok: false, error: "Route not found." }, 404);
      }
    } catch (error) {
      const status = error.status || (/sign[- ]in|token|session/i.test(error.message || "") ? 401 : 500);
      response = json({
        ok: false,
        error: status === 500 ? "The request could not be completed." : error.message
      }, status);
    }

    const headers = new Headers(response.headers);
    for (const [key, value] of Object.entries(cors)) headers.set(key, value);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
// Meetfeed correct repository deployment
