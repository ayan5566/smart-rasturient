import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

function parseAllowedOrigins(rawEnv: string): Set<string> {
  const allowed = new Set<string>();
  for (const part of rawEnv.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      allowed.add(new URL(trimmed).origin);
    } catch {
      // Ignore malformed origin entries
    }
  }
  return allowed;
}

function normalizeOrigin(rawOrigin: string): string {
  const trimmed = rawOrigin.trim();
  if (!trimmed) return '';
  try {
    return new URL(trimmed).origin;
  } catch {
    return '';
  }
}

function escapeIlikePattern(val: string): string {
  return val.replace(/[\\%_]/g, (m) => '\\' + m);
}

function buildCorsHeaders(origin: string): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Vary': 'Origin',
  };
}

function jsonResponse(
  status: number,
  body: Record<string, unknown>,
  corsHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...corsHeaders,
    },
  });
}

Deno.serve(async (req: Request): Promise<Response> => {
  const allowedOrigins = parseAllowedOrigins(Deno.env.get('ALLOWED_ORIGINS') ?? '');
  const reqOrigin = normalizeOrigin(req.headers.get('origin') ?? '');

  if (!reqOrigin || !allowedOrigins.has(reqOrigin)) {
    return jsonResponse(403, {
      success: false,
      code: 'ORIGIN_NOT_ALLOWED',
      message: 'Origin is not permitted.',
    });
  }

  const corsHeaders = buildCorsHeaders(reqOrigin);

  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (req.method !== 'POST') {
    return jsonResponse(405, {
      success: false,
      code: 'METHOD_NOT_ALLOWED',
      message: 'Method not allowed.',
    }, corsHeaders);
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  const rzpKeyId = Deno.env.get('RAZORPAY_KEY_ID') ?? '';
  const rzpKeySecret = Deno.env.get('RAZORPAY_KEY_SECRET') ?? '';

  if (!supabaseUrl || !serviceRoleKey || !rzpKeyId || !rzpKeySecret) {
    return jsonResponse(500, {
      success: false,
      code: 'SERVER_CONFIG_MISSING',
      message: 'Payment gateway configuration is incomplete on server.',
    }, corsHeaders);
  }

  const authHeader = req.headers.get('authorization') ?? '';
  const bearerMatch = authHeader.match(/^Bearer\s+(.+)$/i);
  const jwt = bearerMatch ? bearerMatch[1].trim() : '';

  if (!jwt) {
    return jsonResponse(401, {
      success: false,
      code: 'UNAUTHORIZED',
      message: 'Authentication required.',
    }, corsHeaders);
  }

  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });

  const { data: userData, error: userErr } = await supabaseAdmin.auth.getUser(jwt);
  const ownerEmail = userData?.user?.email?.trim() ?? '';
  if (userErr || !ownerEmail) {
    return jsonResponse(401, {
      success: false,
      code: 'UNAUTHORIZED',
      message: 'Invalid or expired workspace session.',
    }, corsHeaders);
  }

  let body: { plan_type?: unknown; return_url?: unknown };
  try {
    body = await req.json();
  } catch {
    return jsonResponse(400, {
      success: false,
      code: 'INVALID_JSON',
      message: 'Invalid JSON request body.',
    }, corsHeaders);
  }

  const planType = String(body?.plan_type ?? '').trim().toLowerCase();
  if (planType !== 'monthly' && planType !== 'yearly') {
    return jsonResponse(400, {
      success: false,
      code: 'INVALID_PLAN_TYPE',
      message: 'Plan type must be monthly or yearly.',
    }, corsHeaders);
  }

  let validatedReturnUrl = '';
  try {
    const parsedReturn = new URL(String(body?.return_url ?? '').trim());
    if (!allowedOrigins.has(parsedReturn.origin)) {
      return jsonResponse(400, {
        success: false,
        code: 'INVALID_RETURN_URL',
        message: 'Return URL origin is not allowed.',
      }, corsHeaders);
    }
    parsedReturn.searchParams.set('payment', 'success');
    validatedReturnUrl = parsedReturn.toString();
  } catch {
    return jsonResponse(400, {
      success: false,
      code: 'INVALID_RETURN_URL',
      message: 'Valid return URL is required.',
    }, corsHeaders);
  }

  const { data: subCandidates, error: subErr } = await supabaseAdmin
    .from('subscriptions')
    .select('id, user_phone, status, monthly_price, yearly_price, founder_label')
    .ilike('id', escapeIlikePattern(ownerEmail));

  if (subErr) {
    console.error('subscriptions lookup error:', subErr.message);
    return jsonResponse(500, {
      success: false,
      code: 'SUBSCRIPTION_LOOKUP_FAILED',
      message: 'Unable to verify subscription pricing right now.',
    }, corsHeaders);
  }

  const sub = Array.isArray(subCandidates)
    ? subCandidates.find((row) => String(row?.id ?? '').trim().toLowerCase() === ownerEmail.toLowerCase())
    : null;

  if (!sub) {
    return jsonResponse(404, {
      success: false,
      code: 'SUBSCRIPTION_NOT_FOUND',
      message: 'Subscription profile not found for this workspace.',
    }, corsHeaders);
  }

  const normalizedStatus = String(sub.status ?? '').trim().toLowerCase();
  if (normalizedStatus === 'suspended') {
    return jsonResponse(403, {
      success: false,
      code: 'ACCOUNT_SUSPENDED',
      message: 'Your workspace account is suspended. Please contact RestroFlow support.',
    }, corsHeaders);
  }

  const rawPrice = planType === 'monthly' ? sub.monthly_price : sub.yearly_price;
  const priceInr = Number(rawPrice);
  if (!Number.isFinite(priceInr) || priceInr <= 0) {
    return jsonResponse(400, {
      success: false,
      code: 'PRICE_NOT_CONFIGURED',
      message: 'Custom deal pricing is not set for your account yet. Please contact RestroFlow support.',
    }, corsHeaders);
  }

  const amountPaise = Math.round(priceInr * 100);
  if (amountPaise <= 0) {
    return jsonResponse(400, {
      success: false,
      code: 'PRICE_NOT_CONFIGURED',
      message: 'Custom deal pricing is not set for your account yet. Please contact RestroFlow support.',
    }, corsHeaders);
  }

  const minReusableExpiryIso = new Date(Date.now() + 5 * 60 * 1000).toISOString();
  const { data: reusableRows, error: reuseErr } = await supabaseAdmin
    .from('subscription_payments')
    .select('razorpay_payment_link_id, short_url, expected_amount_paise, expires_at, hotel_id')
    .ilike('hotel_id', escapeIlikePattern(sub.id))
    .eq('plan_type', planType)
    .eq('expected_amount_paise', amountPaise)
    .eq('status', 'created')
    .gt('expires_at', minReusableExpiryIso)
    .order('created_at', { ascending: false })
    .limit(5);

  if (!reuseErr && Array.isArray(reusableRows)) {
    const existing = reusableRows.find((r) =>
      String(r?.hotel_id ?? '').trim().toLowerCase() === String(sub.id).trim().toLowerCase() &&
      Boolean(r?.short_url) &&
      Boolean(r?.razorpay_payment_link_id)
    );
    if (existing) {
      return jsonResponse(200, {
        success: true,
        reused: true,
        short_url: existing.short_url,
        payment_link_id: existing.razorpay_payment_link_id,
        amount_inr: priceInr,
        plan_type: planType,
      }, corsHeaders);
    }
  }

  const oneHourAgoIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const { data: recentRows, error: rateErr } = await supabaseAdmin
    .from('subscription_payments')
    .select('id, hotel_id')
    .ilike('hotel_id', escapeIlikePattern(sub.id))
    .gte('created_at', oneHourAgoIso);

  if (!rateErr && Array.isArray(recentRows)) {
    const recentCount = recentRows.filter((r) =>
      String(r?.hotel_id ?? '').trim().toLowerCase() === String(sub.id).trim().toLowerCase()
    ).length;
    if (recentCount >= 5) {
      return jsonResponse(429, {
        success: false,
        code: 'RATE_LIMITED',
        message: 'Too many payment links generated. Please wait before trying again.',
      }, corsHeaders);
    }
  }

  const expireByUnix = Math.floor(Date.now() / 1000) + 30 * 60;
  const planLabel = planType === 'yearly' ? 'Yearly Enterprise' : 'Monthly Pack';

  const digitsOnly = String(sub.user_phone ?? '').replace(/\D+/g, '');
  const last10Digits = digitsOnly.length >= 10 ? digitsOnly.slice(-10) : '';
  const customerObj: Record<string, string> = {
    email: sub.id,
  };
  if (/^[6-9]\d{9}$/.test(last10Digits)) {
    customerObj.contact = '+91' + last10Digits;
  }
  const founderLabel = String(sub.founder_label ?? '').trim();
  if (founderLabel && founderLabel !== 'VPA_EDIT_GRANTED' && founderLabel !== 'VPA_EDIT_LOCKED') {
    customerObj.name = founderLabel.slice(0, 80);
  }

  const basicAuth = 'Basic ' + btoa(`${rzpKeyId}:${rzpKeySecret}`);

  let rzpData: { id?: string; short_url?: string; error?: { description?: string } };
  try {
    const rzpRes = await fetch('https://api.razorpay.com/v1/payment_links', {
      method: 'POST',
      headers: {
        'Authorization': basicAuth,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        amount: amountPaise,
        currency: 'INR',
        accept_partial: false,
        expire_by: expireByUnix,
        description: `RestroFlow ${planLabel} Subscription`,
        customer: customerObj,
        notify: { sms: false, email: true },
        reminder_enable: false,
        notes: {
          hotel_id: sub.id,
          plan_type: planType,
        },
        callback_url: validatedReturnUrl,
        callback_method: 'get',
      }),
    });

    rzpData = await rzpRes.json();
    if (!rzpRes.ok || !rzpData?.id || !rzpData?.short_url) {
      console.error('Razorpay payment link creation failed:', rzpRes.status, rzpData);
      return jsonResponse(502, {
        success: false,
        code: 'RAZORPAY_API_ERROR',
        message: rzpData?.error?.description || 'Unable to create Razorpay payment link.',
      }, corsHeaders);
    }
  } catch (err) {
    console.error('Razorpay network exception:', err);
    return jsonResponse(502, {
      success: false,
      code: 'RAZORPAY_API_ERROR',
      message: 'Payment gateway temporarily unreachable. Please try again.',
    }, corsHeaders);
  }

  const { error: insertErr } = await supabaseAdmin
    .from('subscription_payments')
    .insert({
      hotel_id: sub.id,
      plan_type: planType,
      expected_amount_paise: amountPaise,
      currency: 'INR',
      razorpay_payment_link_id: rzpData.id,
      short_url: rzpData.short_url,
      expires_at: new Date(expireByUnix * 1000).toISOString(),
      status: 'created',
      notes_meta: {
        plan_type: planType,
        amount_inr: priceInr,
      },
    });

  if (insertErr) {
    console.error('Ledger insert failed after Razorpay link creation:', insertErr.message);
    try {
      await fetch(`https://api.razorpay.com/v1/payment_links/${encodeURIComponent(rzpData.id)}/cancel`, {
        method: 'POST',
        headers: {
          'Authorization': basicAuth,
        },
      });
    } catch (cancelErr) {
      console.error('Best-effort Razorpay link cancel failed:', cancelErr);
    }

    return jsonResponse(500, {
      success: false,
      code: 'LEDGER_WRITE_FAILED',
      message: 'Unable to initialize payment safely. Please try again.',
    }, corsHeaders);
  }

  return jsonResponse(200, {
    success: true,
    reused: false,
    short_url: rzpData.short_url,
    payment_link_id: rzpData.id,
    amount_inr: priceInr,
    plan_type: planType,
  }, corsHeaders);
});
