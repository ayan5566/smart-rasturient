/**
 * RestroFlow Edge Middleman Worker
 * - Route A: GET  /api/menu-config  (Shared hotel_id-keyed menu cache + QR ownership verification)
 * - Route B: POST /api/purge-menu   (Admin JWT + RLS ownership verified cache purge)
 * - Route C: GET  /img/*            (Immutable Dish Image CDN proxy for Supabase public/dishes/)
 */

const MAX_MEM_MENU_ENTRIES = 200;
const MAX_MEM_QR2HOTEL_ENTRIES = 500;
const MAX_RATE_ENTRIES = 2000;
const QR2HOTEL_TTL_SEC = 300;
const IMAGE_EXTENSIONS_RE = /\.(webp|png|jpe?g|gif|avif)$/i;
const SAFE_IMG_CHARS_RE = /^[A-Za-z0-9._/@-]+$/;
const SAFE_QR_CHARS_RE = /^[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/;
const SAFE_HOTEL_HINT_RE = /^[A-Za-z0-9_@.-]{3,128}$/;

// Isolate-scoped LRU maps (fallback / Layer 1 fast cache; works cleanly with or without KV)
const memMenuCache = new Map();
const memQr2HotelCache = new Map();
const ipRateWindows = new Map();

function lruGet(map, key) {
    const entry = map.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAt) {
        map.delete(key);
        return null;
    }
    map.delete(key);
    map.set(key, entry);
    return entry;
}

function lruSet(map, key, value, ttlSec, maxEntries) {
    const ttlMs = Math.max(1000, Number(ttlSec || 60) * 1000);
    if (map.has(key)) {
        map.delete(key);
    } else if (map.size >= maxEntries) {
        const oldestKey = map.keys().next().value;
        if (oldestKey !== undefined) map.delete(oldestKey);
    }
    map.set(key, {
        value,
        cachedAt: Date.now(),
        expiresAt: Date.now() + ttlMs
    });
}

function getAllowedOriginsSet(env) {
    return new Set(
        String(env.ALLOWED_ORIGINS || '')
            .split(',')
            .map(s => s.trim())
            .filter(Boolean)
    );
}

function getClientIp(request) {
    const cfIp = request.headers.get('CF-Connecting-IP');
    if (cfIp) return cfIp.trim();
    const xff = request.headers.get('X-Forwarded-For');
    if (xff) return xff.split(',')[0].trim();
    return 'unknown';
}

function checkRateLimit(bucket, clientIp, limitPerMin) {
    const now = Date.now();
    const windowMs = 60000;
    const key = `${bucket}:${clientIp}`;

    let timestamps = ipRateWindows.get(key);
    if (!timestamps) {
        if (ipRateWindows.size >= MAX_RATE_ENTRIES) {
            const oldestKey = ipRateWindows.keys().next().value;
            if (oldestKey !== undefined) ipRateWindows.delete(oldestKey);
        }
        timestamps = [];
    } else {
        ipRateWindows.delete(key);
        timestamps = timestamps.filter(ts => (now - ts) < windowMs);
    }

    if (timestamps.length >= limitPerMin) {
        ipRateWindows.set(key, timestamps);
        const oldest = timestamps[0] || now;
        const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
        return { allowed: false, retryAfterSec };
    }

    timestamps.push(now);
    ipRateWindows.set(key, timestamps);
    return { allowed: true, retryAfterSec: 0 };
}

function buildCorsHeaders(request, env) {
    const allowedOrigins = getAllowedOriginsSet(env);
    const origin = (request.headers.get('Origin') || '').trim();
    const headers = new Headers();
    headers.set('Vary', 'Origin');

    if (origin && allowedOrigins.has(origin)) {
        headers.set('Access-Control-Allow-Origin', origin);
        headers.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        headers.set('Access-Control-Allow-Headers', 'Content-Type, Authorization, apikey');
        headers.set('Access-Control-Expose-Headers', 'X-RF-Cache, X-RF-Cache-Layer, Date');
        headers.set('Access-Control-Max-Age', '86400');
    }

    return { headers, origin, isAllowedOrigin: !origin || allowedOrigins.has(origin) };
}

function jsonResponse(payload, status, baseHeaders, extraHeaders = {}) {
    const headers = new Headers(baseHeaders || {});
    headers.set('Content-Type', 'application/json; charset=utf-8');
    for (const [k, v] of Object.entries(extraHeaders)) {
        if (v !== undefined && v !== null) headers.set(k, String(v));
    }
    return new Response(JSON.stringify(payload), { status, headers });
}

function getSupabasePublishableKey(env) {
    return String(env.SUPABASE_ANON_KEY || env.SUPABASE_PUBLISHABLE_KEY || '').trim();
}

function getSupabaseBaseUrl(env) {
    return String(env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
}

async function sha256Hex(input) {
    const bytes = new TextEncoder().encode(String(input || ''));
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    const arr = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < arr.length; i++) {
        hex += arr[i].toString(16).padStart(2, '0');
    }
    return hex;
}

/**
 * Pure RFC 1321 MD5 implementation (UTF-8 aware) matching Postgres md5(text)
 * so Admin purge computes the exact same rfh_<24hex> opaque hotel key.
 */
function md5Hex(input) {
    const utf8 = new TextEncoder().encode(String(input || ''));
    const bitLen = utf8.length * 8;
    const padLen = ((utf8.length + 8) % 64 === 0) ? (utf8.length + 8) : (utf8.length + 8 + (64 - ((utf8.length + 8) % 64)));
    const buf = new Uint8Array(padLen);
    buf.set(utf8);
    buf[utf8.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(padLen - 8, bitLen >>> 0, true);
    view.setUint32(padLen - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);

    let a0 = 0x67452301;
    let b0 = 0xefcdab89;
    let c0 = 0x98badcfe;
    let d0 = 0x10325476;

    const S = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ];
    const K = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    ];

    const rotl = (x, c) => ((x << c) | (x >>> (32 - c))) >>> 0;
    const toHexLE = (n) => {
        let s = '';
        for (let i = 0; i < 4; i++) {
            s += ((n >>> (i * 8)) & 0xff).toString(16).padStart(2, '0');
        }
        return s;
    };

    const M = new Uint32Array(16);
    for (let offset = 0; offset < buf.length; offset += 64) {
        for (let i = 0; i < 16; i++) {
            M[i] = view.getUint32(offset + i * 4, true);
        }
        let A = a0, B = b0, C = c0, D = d0;
        for (let i = 0; i < 64; i++) {
            let F, g;
            if (i < 16) {
                F = (B & C) | ((~B) & D);
                g = i;
            } else if (i < 32) {
                F = (D & B) | ((~D) & C);
                g = (5 * i + 1) % 16;
            } else if (i < 48) {
                F = B ^ C ^ D;
                g = (3 * i + 5) % 16;
            } else {
                F = C ^ (B | (~D));
                g = (7 * i) % 16;
            }
            const temp = D;
            D = C;
            C = B;
            const sum = (A + F + K[i] + M[g]) >>> 0;
            B = (B + rotl(sum, S[i])) >>> 0;
            A = temp;
        }
        a0 = (a0 + A) >>> 0;
        b0 = (b0 + B) >>> 0;
        c0 = (c0 + C) >>> 0;
        d0 = (d0 + D) >>> 0;
    }

    return toHexLE(a0) + toHexLE(b0) + toHexLE(c0) + toHexLE(d0);
}

function toPublicHotelId(rawHotelId) {
    const normalized = String(rawHotelId || '').trim().toLowerCase();
    if (!normalized) return '';
    if (/^rfh_[a-f0-9]{24}$/.test(normalized)) return normalized;
    return 'rfh_' + md5Hex(normalized).slice(0, 24);
}

function syntheticCacheRequest(key) {
    return new Request(`https://rf-edge-cache.internal/${encodeURIComponent(key)}`, {
        method: 'GET'
    });
}

async function readEdgeCacheJson(key) {
    try {
        const edgeCache = (typeof caches !== 'undefined' && caches) ? caches.default : null;
        if (!edgeCache) return null;
        const match = await edgeCache.match(syntheticCacheRequest(key));
        if (!match) return null;
        const expHeader = Number(match.headers.get('X-RF-Expires-At') || '0');
        if (expHeader && Date.now() >= expHeader) {
            await edgeCache.delete(syntheticCacheRequest(key)).catch(() => { });
            return null;
        }
        const text = await match.text();
        return JSON.parse(text);
    } catch (e) {
        return null;
    }
}

async function writeEdgeCacheJson(key, valueObj, ttlSec) {
    try {
        const edgeCache = (typeof caches !== 'undefined' && caches) ? caches.default : null;
        if (!edgeCache) return;
        const expiresAt = Date.now() + (Math.max(10, Number(ttlSec || 60)) * 1000);
        const res = new Response(JSON.stringify(valueObj), {
            status: 200,
            headers: {
                'Content-Type': 'application/json; charset=utf-8',
                'Cache-Control': `public, max-age=${Math.max(10, Math.floor(ttlSec))}`,
                'X-RF-Expires-At': String(expiresAt)
            }
        });
        await edgeCache.put(syntheticCacheRequest(key), res);
    } catch (e) { }
}

async function readLayeredCache(key, env, memMap) {
    const l1 = lruGet(memMap, key);
    if (l1 && l1.value !== undefined) {
        return { data: l1.value, cacheStatus: 'HIT-MEM', cacheLayer: 'memory' };
    }

    const l2 = await readEdgeCacheJson(key);
    if (l2 !== null && l2 !== undefined) {
        return { data: l2, cacheStatus: 'HIT-EDGE', cacheLayer: 'edge' };
    }

    if (env && env.RF_EDGE_KV && typeof env.RF_EDGE_KV.get === 'function') {
        try {
            const rawKv = await env.RF_EDGE_KV.get(key, 'text');
            if (rawKv) {
                const parsed = JSON.parse(rawKv);
                return { data: parsed, cacheStatus: 'HIT-KV', cacheLayer: 'kv' };
            }
        } catch (e) { }
    }

    return null;
}

async function writeLayeredCache(key, valueObj, ttlSec, env, ctx, memMap, maxEntries) {
    const cleanTtl = Math.max(10, Math.floor(Number(ttlSec || 600)));
    lruSet(memMap, key, valueObj, cleanTtl, maxEntries);

    const tasks = [];
    tasks.push(writeEdgeCacheJson(key, valueObj, cleanTtl));
    if (env && env.RF_EDGE_KV && typeof env.RF_EDGE_KV.put === 'function') {
        tasks.push(
            env.RF_EDGE_KV.put(key, JSON.stringify(valueObj), {
                expirationTtl: Math.max(60, cleanTtl)
            }).catch(() => { })
        );
    }
    if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(Promise.allSettled(tasks));
    } else {
        await Promise.allSettled(tasks);
    }
}

async function deleteAllCacheLayers(keys, env, ctx) {
    const tasks = [];
    for (const key of keys) {
        if (!key) continue;
        memMenuCache.delete(key);
        if (typeof caches !== 'undefined' && caches && caches.default) {
            tasks.push(caches.default.delete(syntheticCacheRequest(key)).catch(() => { }));
        }
        if (env && env.RF_EDGE_KV && typeof env.RF_EDGE_KV.delete === 'function') {
            tasks.push(env.RF_EDGE_KV.delete(key).catch(() => { }));
        }
    }
    if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(Promise.allSettled(tasks));
    } else {
        await Promise.allSettled(tasks);
    }
}

function buildFreshMenuResponse(cachedPayload, ttlSec, corsHeaders, cacheStatus, cacheLayer) {
    // Always inject current edge clock so cached menu does not skew client TIMED schedule offset
    const freshPayload = {
        ...cachedPayload,
        server_time: new Date().toISOString()
    };
    const headers = new Headers(corsHeaders || {});
    headers.set('Content-Type', 'application/json; charset=utf-8');
    headers.set('Cache-Control', `public, max-age=30, s-maxage=${ttlSec}`);
    headers.set('X-RF-Cache', cacheStatus);
    headers.set('X-RF-Cache-Layer', cacheLayer);
    return new Response(JSON.stringify(freshPayload), { status: 200, headers });
}

async function handleMenuConfigRoute(request, url, env, ctx, corsHeaders) {
    const rl = checkRateLimit('menu', getClientIp(request), 60);
    if (!rl.allowed) {
        return jsonResponse(
            { success: false, code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' },
            429,
            corsHeaders,
            { 'Retry-After': rl.retryAfterSec }
        );
    }

    const qr = (url.searchParams.get('qr') || '').trim();
    if (!qr || qr.length < 8 || qr.length > 256 || !SAFE_QR_CHARS_RE.test(qr)) {
        return jsonResponse(
            { success: false, code: 'INVALID_TABLE_TOKEN', message: 'Invalid or missing table QR parameter.' },
            400,
            corsHeaders
        );
    }

    const rawHintHotel = (url.searchParams.get('hotel_id') || '').trim();
    const hintHotelId = (rawHintHotel && SAFE_HOTEL_HINT_RE.test(rawHintHotel)) ? rawHintHotel : '';
    const rawVer = (url.searchParams.get('v') || '').trim();
    const numericVersion = /^\d+$/.test(rawVer) ? rawVer : '';
    const ttlSec = Math.max(30, parseInt(env.MENU_CACHE_TTL_SEC || '600', 10) || 600);

    const qrHash = (await sha256Hex(qr)).slice(0, 32);
    const qrMapKey = `qr2hotel:${qrHash}`;

    // Verify qr -> hotel_id binding via cached mapping BEFORE sharing a hotel_id menu entry,
    // so an attacker cannot read another hotel's menu with a forged ?qr=fake&hotel_id=victim query.
    let verifiedHotelId = '';
    const qrMapHit = await readLayeredCache(qrMapKey, env, memQr2HotelCache);
    if (qrMapHit && typeof qrMapHit.data === 'string' && qrMapHit.data) {
        const mappedHotel = qrMapHit.data;
        if (!hintHotelId || hintHotelId.toLowerCase() === mappedHotel.toLowerCase()) {
            verifiedHotelId = mappedHotel;
        }
        if (qrMapHit.cacheLayer !== 'memory') {
            lruSet(memQr2HotelCache, qrMapKey, mappedHotel, QR2HOTEL_TTL_SEC, MAX_MEM_QR2HOTEL_ENTRIES);
        }
    }

    const candidateKeys = [];
    if (verifiedHotelId) {
        if (numericVersion) {
            candidateKeys.push(`menu:h:${verifiedHotelId}:v:${numericVersion}`);
        } else {
            candidateKeys.push(`menu:h:${verifiedHotelId}:latest`);
        }
    } else if (!hintHotelId && !numericVersion) {
        candidateKeys.push(`menu:qr:${qrHash}:latest`);
    }

    for (const cacheKey of candidateKeys) {
        const hit = await readLayeredCache(cacheKey, env, memMenuCache);
        if (hit && hit.data && hit.data.success === true && hit.data.hotel_id) {
            // Backfill faster layers cleanly when served from Edge/KV
            if (hit.cacheLayer === 'kv') {
                await writeLayeredCache(cacheKey, hit.data, ttlSec, null, ctx, memMenuCache, MAX_MEM_MENU_ENTRIES);
            } else if (hit.cacheLayer === 'edge') {
                lruSet(memMenuCache, cacheKey, hit.data, ttlSec, MAX_MEM_MENU_ENTRIES);
            }
            return buildFreshMenuResponse(hit.data, ttlSec, corsHeaders, hit.cacheStatus, hit.cacheLayer);
        }
    }

    // Cache MISS -> fetch fresh menu from Supabase RPC
    const supabaseUrl = getSupabaseBaseUrl(env);
    const publishableKey = getSupabasePublishableKey(env);
    if (!supabaseUrl || !publishableKey) {
        return jsonResponse(
            { success: false, code: 'EDGE_MISCONFIGURED', message: 'Edge backend settings incomplete.' },
            500,
            corsHeaders
        );
    }

    let upstreamRes;
    try {
        upstreamRes = await fetch(`${supabaseUrl}/rest/v1/rpc/get_customer_hotel_config`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'apikey': publishableKey,
                'Authorization': `Bearer ${publishableKey}`
            },
            body: JSON.stringify({ p_qr_token: qr })
        });
    } catch (err) {
        return jsonResponse(
            { success: false, code: 'UPSTREAM_UNREACHABLE', message: 'Unable to reach origin database.' },
            502,
            corsHeaders,
            { 'X-RF-Cache': 'MISS', 'X-RF-Cache-Layer': 'origin' }
        );
    }

    let payload = null;
    try {
        payload = await upstreamRes.json();
    } catch (e) {
        return jsonResponse(
            { success: false, code: 'INVALID_UPSTREAM_JSON', message: 'Invalid origin payload.' },
            502,
            corsHeaders,
            { 'X-RF-Cache': 'MISS', 'X-RF-Cache-Layer': 'origin' }
        );
    }

    // Never cache failed responses or INVALID_TABLE_TOKEN
    if (upstreamRes.status !== 200 || !payload || payload.success !== true || !payload.hotel_id) {
        const passStatus = (upstreamRes.status >= 400 && upstreamRes.status < 600) ? upstreamRes.status : 200;
        return jsonResponse(
            payload || { success: false, code: 'CONFIG_ERROR', message: 'Menu config unavailable.' },
            passStatus,
            corsHeaders,
            {
                'Cache-Control': 'no-store',
                'X-RF-Cache': 'MISS',
                'X-RF-Cache-Layer': 'origin'
            }
        );
    }

    const resolvedHotelId = String(payload.hotel_id).trim();
    const resolvedVersion = (payload.config_version !== undefined && payload.config_version !== null)
        ? String(payload.config_version).trim()
        : '';

    const writePromises = [
        writeLayeredCache(qrMapKey, resolvedHotelId, QR2HOTEL_TTL_SEC, env, ctx, memQr2HotelCache, MAX_MEM_QR2HOTEL_ENTRIES),
        writeLayeredCache(`menu:h:${resolvedHotelId}:latest`, payload, ttlSec, env, ctx, memMenuCache, MAX_MEM_MENU_ENTRIES)
    ];
    if (resolvedVersion && /^\d+$/.test(resolvedVersion)) {
        writePromises.push(
            writeLayeredCache(`menu:h:${resolvedHotelId}:v:${resolvedVersion}`, payload, ttlSec, env, ctx, memMenuCache, MAX_MEM_MENU_ENTRIES)
        );
    }

    if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(Promise.allSettled(writePromises));
    } else {
        await Promise.allSettled(writePromises);
    }

    const okHeaders = new Headers(corsHeaders || {});
    okHeaders.set('Cache-Control', `public, max-age=30, s-maxage=${ttlSec}`);
    okHeaders.set('X-RF-Cache', 'MISS');
    okHeaders.set('X-RF-Cache-Layer', 'origin');
    return jsonResponse(payload, 200, okHeaders);
}

async function handlePurgeMenuRoute(request, env, ctx, corsHeaders) {
    const rl = checkRateLimit('purge', getClientIp(request), 30);
    if (!rl.allowed) {
        return jsonResponse(
            { success: false, code: 'RATE_LIMITED', message: 'Too many purge attempts.' },
            429,
            corsHeaders,
            { 'Retry-After': rl.retryAfterSec }
        );
    }

    const authHeader = (request.headers.get('Authorization') || '').trim();
    if (!authHeader.toLowerCase().startsWith('bearer ')) {
        return jsonResponse({ success: false, code: 'UNAUTHORIZED', message: 'Bearer token required.' }, 401, corsHeaders);
    }
    const adminJwt = authHeader.slice(7).trim();
    if (!adminJwt) {
        return jsonResponse({ success: false, code: 'UNAUTHORIZED', message: 'Empty token.' }, 401, corsHeaders);
    }

    let body;
    try {
        body = await request.json();
    } catch (e) {
        return jsonResponse({ success: false, code: 'INVALID_JSON', message: 'Valid JSON body required.' }, 400, corsHeaders);
    }

    const hotelId = String((body && body.hotel_id) || '').trim();
    if (!hotelId || hotelId.length > 160) {
        return jsonResponse({ success: false, code: 'INVALID_INPUT', message: 'Valid hotel_id is required.' }, 400, corsHeaders);
    }

    const supabaseUrl = getSupabaseBaseUrl(env);
    const publishableKey = getSupabasePublishableKey(env);
    if (!supabaseUrl || !publishableKey) {
        return jsonResponse({ success: false, code: 'EDGE_MISCONFIGURED', message: 'Edge backend settings incomplete.' }, 500, corsHeaders);
    }

    // 1. Validate Admin JWT directly against Supabase Auth
    let userRes;
    try {
        userRes = await fetch(`${supabaseUrl}/auth/v1/user`, {
            method: 'GET',
            headers: {
                'apikey': publishableKey,
                'Authorization': `Bearer ${adminJwt}`
            }
        });
    } catch (e) {
        return jsonResponse({ success: false, code: 'AUTH_UPSTREAM_ERROR', message: 'Auth check failed.' }, 502, corsHeaders);
    }

    if (!userRes.ok) {
        return jsonResponse({ success: false, code: 'UNAUTHORIZED', message: 'Invalid or expired admin session.' }, 401, corsHeaders);
    }

    // 2. Verify Admin actually owns hotel_id under Supabase RLS
    let ownerRes;
    let ownerRows = null;
    try {
        ownerRes = await fetch(
            `${supabaseUrl}/rest/v1/hotel_config?id=eq.${encodeURIComponent(hotelId)}&select=id,config_version`,
            {
                method: 'GET',
                headers: {
                    'apikey': publishableKey,
                    'Authorization': `Bearer ${adminJwt}`
                }
            }
        );
        if (ownerRes.ok) {
            ownerRows = await ownerRes.json();
        }
    } catch (e) {
        return jsonResponse({ success: false, code: 'RLS_UPSTREAM_ERROR', message: 'Ownership verification failed.' }, 502, corsHeaders);
    }

    if (!ownerRes.ok || !Array.isArray(ownerRows) || ownerRows.length === 0) {
        return jsonResponse(
            { success: false, code: 'FORBIDDEN', message: 'You do not have permission to purge this hotel cache.' },
            403,
            corsHeaders
        );
    }

    const canonicalRowId = String(ownerRows[0].id || hotelId).trim();
    const publicHotelId = toPublicHotelId(canonicalRowId);
    const currentVer = (ownerRows[0].config_version !== undefined && ownerRows[0].config_version !== null)
        ? String(ownerRows[0].config_version)
        : '';

    const keysToDelete = [
        `menu:h:${publicHotelId}:latest`,
        `menu:h:${canonicalRowId}:latest`
    ];
    if (currentVer && /^\d+$/.test(currentVer)) {
        const verNum = Number(currentVer);
        keysToDelete.push(`menu:h:${publicHotelId}:v:${verNum}`);
        if (verNum > 1) keysToDelete.push(`menu:h:${publicHotelId}:v:${verNum - 1}`);
    }

    await deleteAllCacheLayers(keysToDelete, env, ctx);

    return jsonResponse(
        {
            success: true,
            purged: true,
            hotel_id: publicHotelId
        },
        200,
        corsHeaders,
        { 'Cache-Control': 'no-store' }
    );
}

async function handleImageProxyRoute(request, url, env, ctx, corsHeaders) {
    const rl = checkRateLimit('img', getClientIp(request), 200);
    if (!rl.allowed) {
        return jsonResponse(
            { success: false, code: 'RATE_LIMITED', message: 'Too many image requests.' },
            429,
            corsHeaders,
            { 'Retry-After': rl.retryAfterSec }
        );
    }

    const rawRelPath = url.pathname.slice('/img/'.length);
    // Block query smuggling, backslashes, traversal segments, encoded dots, and control chars
    if (
        !rawRelPath
        || url.search
        || rawRelPath.includes('..')
        || rawRelPath.includes('\\')
        || /%2e/i.test(rawRelPath)
        || /%5c/i.test(rawRelPath)
        || /%00/i.test(rawRelPath)
        || /[\x00-\x1f\x7f]/.test(rawRelPath)
    ) {
        return jsonResponse({ success: false, code: 'INVALID_IMAGE_PATH', message: 'Invalid image path.' }, 400, corsHeaders);
    }

    let decodedPath = '';
    try {
        decodedPath = decodeURIComponent(rawRelPath);
    } catch (e) {
        return jsonResponse({ success: false, code: 'INVALID_IMAGE_PATH', message: 'Malformed image path encoding.' }, 400, corsHeaders);
    }

    if (
        !decodedPath
        || decodedPath.startsWith('/')
        || decodedPath.includes('..')
        || decodedPath.includes('\\')
        || decodedPath.includes('//')
        || /[\x00-\x1f\x7f]/.test(decodedPath)
        || !SAFE_IMG_CHARS_RE.test(decodedPath)
        || !IMAGE_EXTENSIONS_RE.test(decodedPath)
    ) {
        return jsonResponse({ success: false, code: 'INVALID_IMAGE_PATH', message: 'Unsupported image path or extension.' }, 400, corsHeaders);
    }

    const cleanSegments = decodedPath.split('/').filter(Boolean);
    if (cleanSegments.length === 0 || cleanSegments.some(seg => seg === '.' || seg === '..')) {
        return jsonResponse({ success: false, code: 'INVALID_IMAGE_PATH', message: 'Invalid image path segments.' }, 400, corsHeaders);
    }
    const safeUpstreamPath = cleanSegments.map(seg => encodeURIComponent(seg)).join('/');

    const imgTtlSec = Math.max(60, parseInt(env.IMAGE_CACHE_TTL_SEC || '2592000', 10) || 2592000);
    const cacheKeyReq = new Request(`https://rf-edge-img.internal/img/${safeUpstreamPath}`, { method: 'GET' });

    const edgeCache = (typeof caches !== 'undefined' && caches) ? caches.default : null;
    if (edgeCache) {
        try {
            const cachedImg = await edgeCache.match(cacheKeyReq);
            if (cachedImg) {
                const hitHeaders = new Headers(cachedImg.headers);
                hitHeaders.set('X-RF-Cache', 'HIT-EDGE');
                hitHeaders.set('X-RF-Cache-Layer', 'edge');
                hitHeaders.set('X-Content-Type-Options', 'nosniff');
                return new Response(cachedImg.body, { status: cachedImg.status, headers: hitHeaders });
            }
        } catch (e) { }
    }

    const supabaseUrl = getSupabaseBaseUrl(env);
    if (!supabaseUrl) {
        return jsonResponse({ success: false, code: 'EDGE_MISCONFIGURED', message: 'Storage origin not configured.' }, 500, corsHeaders);
    }

    let upstreamRes;
    try {
        upstreamRes = await fetch(`${supabaseUrl}/storage/v1/object/public/dishes/${safeUpstreamPath}`, {
            method: 'GET',
            cf: {
                cacheEverything: true,
                cacheTtl: imgTtlSec
            }
        });
    } catch (e) {
        return jsonResponse({ success: false, code: 'UPSTREAM_UNREACHABLE', message: 'Unable to fetch dish image.' }, 502, corsHeaders);
    }

    const contentType = (upstreamRes.headers.get('content-type') || '').toLowerCase();
    if (upstreamRes.status !== 200 || !contentType.startsWith('image/')) {
        const failStatus = upstreamRes.status >= 400 ? upstreamRes.status : 403;
        return new Response('Image unavailable', {
            status: failStatus,
            headers: {
                'Content-Type': 'text/plain; charset=utf-8',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'X-RF-Cache': 'MISS'
            }
        });
    }

    const outHeaders = new Headers();
    outHeaders.set('Content-Type', upstreamRes.headers.get('content-type') || 'image/webp');
    outHeaders.set('Cache-Control', 'public, max-age=31536000, immutable');
    outHeaders.set('X-Content-Type-Options', 'nosniff');
    outHeaders.set('X-RF-Cache', 'MISS');
    outHeaders.set('X-RF-Cache-Layer', 'origin');
    const contentLength = upstreamRes.headers.get('content-length');
    if (contentLength) outHeaders.set('Content-Length', contentLength);
    const etag = upstreamRes.headers.get('etag');
    if (etag) outHeaders.set('ETag', etag);

    const responseToServe = new Response(upstreamRes.body, { status: 200, headers: outHeaders });

    if (edgeCache) {
        const responseToCache = responseToServe.clone();
        if (ctx && typeof ctx.waitUntil === 'function') {
            ctx.waitUntil(edgeCache.put(cacheKeyReq, responseToCache).catch(() => { }));
        } else {
            await edgeCache.put(cacheKeyReq, responseToCache).catch(() => { });
        }
    }

    return responseToServe;
}

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const { headers: corsHeaders, isAllowedOrigin } = buildCorsHeaders(request, env);

        if (url.pathname.startsWith('/api/')) {
            if (!isAllowedOrigin) {
                return jsonResponse(
                    { success: false, code: 'FORBIDDEN_ORIGIN', message: 'Origin not permitted.' },
                    403,
                    corsHeaders
                );
            }
            if (request.method === 'OPTIONS') {
                return new Response(null, { status: 204, headers: corsHeaders });
            }
            if (url.pathname === '/api/menu-config' && request.method === 'GET') {
                return handleMenuConfigRoute(request, url, env, ctx, corsHeaders);
            }
            if (url.pathname === '/api/purge-menu' && request.method === 'POST') {
                return handlePurgeMenuRoute(request, env, ctx, corsHeaders);
            }
            return jsonResponse({ success: false, code: 'NOT_FOUND', message: 'API route not found.' }, 404, corsHeaders);
        }

        if (url.pathname.startsWith('/img/') && request.method === 'GET') {
            return handleImageProxyRoute(request, url, env, ctx, corsHeaders);
        }

        return new Response('Not Found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
};
