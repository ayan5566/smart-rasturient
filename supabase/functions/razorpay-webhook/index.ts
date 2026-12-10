import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

function jsonResponse(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
    },
  });
}

function timingSafeEqualHex(a: string, b: string): boolean {
  const cleanA = a.trim().toLowerCase();
  const cleanB = b.trim().toLowerCase();
  if (!cleanA || cleanA.length !== cleanB.length) return false;
  let diff = 0;
  for (let i = 0; i < cleanA.length; i++) {
    diff |= cleanA.charCodeAt(i) ^ cleanB.charCodeAt(i);
  }
  return diff === 0;
}

async function computeHmacSha256Hex(secret: string, rawPayload: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuffer = await crypto.subtle.sign('HMAC', key, enc.encode(rawPayload));
  const bytes = new Uint8Array(sigBuffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method !== 'POST') {
    return jsonResponse(405, { success: false, code: 'METHOD_NOT_ALLOWED' });
  }

  const webhookSecret = Deno.env.get('RAZORPAY_WEBHOOK_SECRET') ?? '';
  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';

  if (!webhookSecret || !supabaseUrl || !serviceRoleKey) {
    console.error('Missing webhook server configuration.');
    return jsonResponse(500, { success: false, code: 'SERVER_CONFIG_MISSING' });
  }

  const providedSig = req.headers.get('x-razorpay-signature') ?? '';
  const rawBody = await req.text();

  if (!providedSig || !rawBody) {
    return jsonResponse(401, { success: false, code: 'INVALID_SIGNATURE' });
  }

  try {
    const expectedSig = await computeHmacSha256Hex(webhookSecret, rawBody);
    if (!timingSafeEqualHex(providedSig, expectedSig)) {
      return jsonResponse(401, { success: false, code: 'INVALID_SIGNATURE' });
    }
  } catch (err) {
    console.error('Signature verification failed:', err);
    return jsonResponse(401, { success: false, code: 'INVALID_SIGNATURE' });
  }

  // deno-lint-ignore no-explicit-any
  let payload: any;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return jsonResponse(400, { success: false, code: 'INVALID_JSON' });
  }

  const eventName = String(payload?.event ?? '').trim();
  const paymentLinkEntity = payload?.payload?.payment_link?.entity;
  const paymentEntity = payload?.payload?.payment?.entity;

  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });

  if (eventName === 'payment_link.paid') {
    const linkStatus = String(paymentLinkEntity?.status ?? '').trim().toLowerCase();
    if (linkStatus !== 'paid') {
      console.log('Ignoring payment_link.paid event with non-paid status:', linkStatus);
      return jsonResponse(200, { received: true, ignored: true, reason: 'status_not_paid' });
    }

    const paymentLinkId = String(paymentLinkEntity?.id ?? '').trim();
    const paymentId = String(paymentEntity?.id ?? '').trim();
    const rawAmount = paymentLinkEntity?.amount_paid ?? paymentEntity?.amount ?? 0;
    const paidAmountPaise = Math.round(Number(rawAmount) || 0);
    const currency = String(paymentLinkEntity?.currency ?? paymentEntity?.currency ?? 'INR').trim();
    const notesHotelId = String(paymentLinkEntity?.notes?.hotel_id ?? '').trim();

    const { data: rpcRes, error: rpcErr } = await supabaseAdmin.rpc(
      'activate_subscription_from_razorpay_webhook',
      {
        p_razorpay_payment_link_id: paymentLinkId,
        p_razorpay_payment_id: paymentId,
        p_paid_amount_paise: paidAmountPaise,
        p_currency: currency,
        p_notes_hotel_id: notesHotelId,
      },
    );

    if (rpcErr) {
      console.error('Webhook activation RPC error:', rpcErr.message);
      return jsonResponse(500, {
        success: false,
        code: 'RPC_ERROR',
        message: rpcErr.message,
      });
    }

    console.log('Razorpay payment_link.paid processed:', paymentLinkId, rpcRes);
    return jsonResponse(200, {
      received: true,
      event: eventName,
      result: rpcRes,
    });
  }

  if (eventName === 'payment_link.expired' || eventName === 'payment_link.cancelled') {
    const paymentLinkId = String(paymentLinkEntity?.id ?? '').trim();
    const targetStatus = eventName === 'payment_link.expired' ? 'expired' : 'cancelled';

    const { data: rpcRes, error: rpcErr } = await supabaseAdmin.rpc(
      'mark_razorpay_payment_link_status',
      {
        p_razorpay_payment_link_id: paymentLinkId,
        p_target_status: targetStatus,
      },
    );

    if (rpcErr) {
      console.error('Webhook link status RPC error:', rpcErr.message);
      return jsonResponse(500, {
        success: false,
        code: 'RPC_ERROR',
        message: rpcErr.message,
      });
    }

    console.log(`Razorpay ${eventName} processed:`, paymentLinkId, rpcRes);
    return jsonResponse(200, {
      received: true,
      event: eventName,
      result: rpcRes,
    });
  }

  return jsonResponse(200, {
    received: true,
    ignored: true,
    event: eventName,
  });
});
