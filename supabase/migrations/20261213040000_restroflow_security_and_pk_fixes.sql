-- ============================================================================
-- RestroFlow Security & Schema Hardening Migration
-- Fixes:
--   CRITICAL-1: Storage dishes bucket anon uploads & folder enumeration
--   MEDIUM-2:   table_sessions_pkey oversized JSONB key & duplicate RLS policies
--   HIGH-2:     increment_analytics_counter overloads & anon table privileges
--   HIGH-3:     Arcade start/claim host_claim_secret, ADMIN_LOCKED, & Room PIN gates
-- 100% idempotent; safe to run cleanly with supabase db reset / SQL Editor.
-- ============================================================================

SET local check_function_bodies = off;

-- ----------------------------------------------------------------------------
-- 1. CRITICAL-1: Harden storage.buckets & storage.objects for 'dishes'
-- ----------------------------------------------------------------------------
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('dishes', 'dishes', true, 524288, ARRAY['image/webp', 'image/jpeg', 'image/png'])
ON CONFLICT (id) DO UPDATE
SET public = true,
    file_size_limit = 524288,
    allowed_mime_types = ARRAY['image/webp', 'image/jpeg', 'image/png'];

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_tables
        WHERE schemaname = 'storage'
          AND tablename = 'objects'
          AND NOT rowsecurity
    ) THEN
        EXECUTE 'ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY';
    END IF;
EXCEPTION
    WHEN insufficient_privilege OR undefined_table THEN NULL;
END $$;

-- Drop legacy permissive & anon-read/upload policies on storage.objects
DROP POLICY IF EXISTS "Allow Uploads" ON storage.objects;
DROP POLICY IF EXISTS "Allow Public Access" ON storage.objects;
DROP POLICY IF EXISTS "Give anon users access to JPG images in folder 1d0c8ug_0" ON storage.objects;
DROP POLICY IF EXISTS "Give anon users access to JPG images in folder 1d0c8ug_1" ON storage.objects;
DROP POLICY IF EXISTS "Public read dishes bucket" ON storage.objects;
DROP POLICY IF EXISTS "Owner select dishes bucket" ON storage.objects;
DROP POLICY IF EXISTS "Owner upload dishes bucket" ON storage.objects;
DROP POLICY IF EXISTS "Owner update dishes bucket" ON storage.objects;
DROP POLICY IF EXISTS "Owner delete dishes bucket" ON storage.objects;

-- Direct public HTTP GET /storage/v1/object/public/dishes/<path> keeps working via
-- public=true on storage.buckets, while anon SELECT/list on storage.objects is denied.
CREATE POLICY "Owner select dishes bucket"
    ON storage.objects
    FOR SELECT
    TO authenticated
    USING (
        bucket_id = 'dishes'
        AND (
            coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
            OR (
                nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
                AND lower((storage.foldername(name))[1]) = regexp_replace(lower(trim(coalesce(auth.jwt() ->> 'email', ''))), '[^a-z0-9]', '_', 'g')
            )
        )
    );

CREATE POLICY "Owner upload dishes bucket"
    ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
        bucket_id = 'dishes'
        AND lower(storage.extension(name)) IN ('webp', 'jpg', 'jpeg', 'png')
        AND (
            coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
            OR (
                nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
                AND lower((storage.foldername(name))[1]) = regexp_replace(lower(trim(coalesce(auth.jwt() ->> 'email', ''))), '[^a-z0-9]', '_', 'g')
            )
        )
    );

CREATE POLICY "Owner update dishes bucket"
    ON storage.objects
    FOR UPDATE
    TO authenticated
    USING (
        bucket_id = 'dishes'
        AND (
            coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
            OR (
                nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
                AND lower((storage.foldername(name))[1]) = regexp_replace(lower(trim(coalesce(auth.jwt() ->> 'email', ''))), '[^a-z0-9]', '_', 'g')
            )
        )
    )
    WITH CHECK (
        bucket_id = 'dishes'
        AND lower(storage.extension(name)) IN ('webp', 'jpg', 'jpeg', 'png')
        AND (
            coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
            OR (
                nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
                AND lower((storage.foldername(name))[1]) = regexp_replace(lower(trim(coalesce(auth.jwt() ->> 'email', ''))), '[^a-z0-9]', '_', 'g')
            )
        )
    );

CREATE POLICY "Owner delete dishes bucket"
    ON storage.objects
    FOR DELETE
    TO authenticated
    USING (
        bucket_id = 'dishes'
        AND (
            coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
            OR (
                nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
                AND lower((storage.foldername(name))[1]) = regexp_replace(lower(trim(coalesce(auth.jwt() ->> 'email', ''))), '[^a-z0-9]', '_', 'g')
            )
        )
    );

-- ----------------------------------------------------------------------------
-- 2. MEDIUM-2: Replace oversized table_sessions_pkey & drop duplicate policies
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    v_pk_cols text[];
BEGIN
    SELECT array_agg(a.attname::text ORDER BY u.ord)
    INTO v_pk_cols
    FROM pg_constraint c
    CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
    JOIN pg_attribute a
      ON a.attrelid = c.conrelid AND a.attnum = u.attnum
    WHERE c.conrelid = 'public.table_sessions'::regclass
      AND c.contype = 'p';

    IF v_pk_cols IS DISTINCT FROM ARRAY['table_id']::text[] THEN
        ALTER TABLE public.table_sessions DROP CONSTRAINT IF EXISTS table_sessions_pkey;
        ALTER TABLE public.table_sessions ADD CONSTRAINT table_sessions_pkey PRIMARY KEY (table_id);
    END IF;

    ALTER TABLE public.table_sessions DROP CONSTRAINT IF EXISTS table_sessions_table_id_key;
END $$;

DROP POLICY IF EXISTS "Owner manage own table sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Admin full access to own blocked_order_devices" ON public.blocked_order_devices;
DROP POLICY IF EXISTS "Admin full access to own room_access_pins" ON public.room_access_pins;

-- ----------------------------------------------------------------------------
-- 3. HIGH-2: Drop increment_analytics_counter overloads, replace KDS helper,
--            and lock down dish_sales_analytics, hotel_profiles, users
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.increment_analytics_counter(text, text, integer);
DROP FUNCTION IF EXISTS public.increment_analytics_counter(uuid, text, integer);

DROP FUNCTION IF EXISTS public._record_kds_dish_sales_analytics(text, text, integer);

CREATE OR REPLACE FUNCTION public._record_kds_dish_sales_analytics(
    p_hotel_id text,
    p_dish_name text,
    p_qty_increment integer DEFAULT 1
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_qty bigint := greatest(1, least(500, coalesce(p_qty_increment, 1)));
    v_hotel_uuid uuid := NULL;
BEGIN
    IF v_clean_hotel = '' OR v_clean_dish = '' THEN
        RETURN;
    END IF;

    SELECT hc.user_id
    INTO v_hotel_uuid
    FROM public.hotel_config hc
    WHERE lower(hc.id) = lower(v_clean_hotel)
    LIMIT 1;

    IF v_hotel_uuid IS NULL AND v_clean_hotel ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        v_hotel_uuid := v_clean_hotel::uuid;
    END IF;

    IF v_hotel_uuid IS NULL THEN
        RETURN;
    END IF;

    INSERT INTO public.dish_sales_analytics (hotel_id, dish_name, total_qty_sold, total_times_ordered)
    VALUES (v_hotel_uuid, v_clean_dish, v_qty, 1)
    ON CONFLICT (hotel_id, dish_name) DO UPDATE
    SET total_qty_sold = public.dish_sales_analytics.total_qty_sold + EXCLUDED.total_qty_sold,
        total_times_ordered = public.dish_sales_analytics.total_times_ordered + 1;
END;
$function$;

REVOKE ALL ON FUNCTION public._record_kds_dish_sales_analytics(text, text, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public._record_kds_dish_sales_analytics(text, text, integer) TO postgres, service_role;

DROP FUNCTION IF EXISTS public.complete_kds_order_with_analytics(uuid, text);

CREATE OR REPLACE FUNCTION public.complete_kds_order_with_analytics(
    p_order_id uuid,
    p_hotel_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_order record;
    v_item record;
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND (v_caller_email = '' OR v_caller_email <> lower(v_clean_hotel))) THEN
        RETURN jsonb_build_object('success', false, 'code', 'UNAUTHORIZED', 'message', 'Admin authentication required.');
    END IF;

    IF p_order_id IS NULL OR v_clean_hotel = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Order ID and Hotel ID are required.');
    END IF;

    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_order
    FROM public.active_orders ao
    WHERE ao.id = p_order_id
      AND lower(ao.hotel_id) = lower(v_clean_hotel)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'code', 'NOT_FOUND', 'message', 'Active order not found.');
    END IF;

    IF v_order.status = 'COMPLETED' OR v_order.status = 'CANCELLED' THEN
        RETURN jsonb_build_object('success', true, 'code', 'ALREADY_FINALIZED', 'order_id', p_order_id);
    END IF;

    UPDATE public.active_orders
    SET status = 'COMPLETED'
    WHERE id = p_order_id;

    FOR v_item IN
        SELECT dish_name, greatest(1, coalesce(qty, 1)) AS item_qty
        FROM public.order_items
        WHERE order_id = p_order_id
    LOOP
        BEGIN
            PERFORM public._record_kds_dish_sales_analytics(v_order.hotel_id, v_item.dish_name, v_item.item_qty);
        EXCEPTION
            WHEN OTHERS THEN NULL;
        END;
    END LOOP;

    RETURN jsonb_build_object('success', true, 'code', 'ORDER_COMPLETED', 'order_id', p_order_id);
END;
$function$;

REVOKE ALL ON FUNCTION public.complete_kds_order_with_analytics(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.complete_kds_order_with_analytics(uuid, text) TO authenticated, postgres, service_role;

-- Lock down analytics/profile/user tables against anon & unauthenticated access
REVOKE ALL ON TABLE public.dish_sales_analytics, public.hotel_profiles, public.users FROM PUBLIC, anon;
ALTER TABLE public.dish_sales_analytics ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.hotel_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Owner manage own dish_sales_analytics" ON public.dish_sales_analytics;
CREATE POLICY "Owner manage own dish_sales_analytics"
    ON public.dish_sales_analytics
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR hotel_id = auth.uid()
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR hotel_id = auth.uid()
    );

DROP POLICY IF EXISTS "Owner manage own hotel_profiles" ON public.hotel_profiles;
CREATE POLICY "Owner manage own hotel_profiles"
    ON public.hotel_profiles
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR id = auth.uid()
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR id = auth.uid()
    );

DROP POLICY IF EXISTS "Owner manage own users" ON public.users;
CREATE POLICY "Owner manage own users"
    ON public.users
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR id = auth.uid()
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR id = auth.uid()
    );

-- ----------------------------------------------------------------------------
-- 4. HIGH-3: Enforce HOST_LOCKED / ADMIN_LOCKED / Room PIN & Cap Validation
--            on start_arcade_session and claim_arcade_game_discount
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.start_arcade_session(text, text);
DROP FUNCTION IF EXISTS public.start_arcade_session(text, text, text);

CREATE OR REPLACE FUNCTION public.start_arcade_session(
    p_qr_token text DEFAULT ''::text,
    p_game_key text DEFAULT ''::text,
    p_host_secret text DEFAULT ''::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_game text := lower(trim(coalesce(p_game_key, '')));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_session record;
    v_has_session boolean := false;
    v_is_room boolean := false;
    v_recent_runs integer := 0;
    v_run_token text;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    IF v_clean_game NOT IN ('flappy', 'space', 'snake', 'brick', 'tower', 'hockey', 'arrow', 'rings') THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_GAME_KEY', 'message', 'Valid arcade game key is required.');
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    v_clean_hotel_id := v_ctx.real_hotel_id;
    v_clean_session_id := v_ctx.canonical_table_id;

    SELECT ts.payment_status, ts.session_mode, ts.host_device_id, ts.host_claim_secret, ts.is_room_checked_in
    INTO v_session
    FROM public.table_sessions ts
    WHERE lower(ts.table_id) = lower(v_clean_session_id)
    LIMIT 1;
    v_has_session := FOUND;

    IF v_has_session AND upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
        RETURN jsonb_build_object('success', false, 'code', 'SESSION_ALREADY_PAID', 'message', 'Bill is already settled; arcade rewards closed.');
    END IF;

    IF v_has_session AND v_session.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object('success', false, 'code', 'TABLE_ADMIN_LOCKED', 'message', 'Ordering and arcade rewards are paused for this table. Please ask staff.');
    END IF;

    v_is_room := public._is_hotel_room_unit(v_clean_hotel_id, v_clean_session_id);
    IF v_is_room THEN
        IF NOT v_has_session OR (coalesce(v_session.is_room_checked_in, false) = false AND coalesce(v_session.session_mode, '') <> 'ROOM_CHECKED_IN') THEN
            RETURN jsonb_build_object('success', false, 'code', 'ROOM_PIN_REQUIRED', 'message', 'Rooms require 4-digit check-in PIN verification before claiming arcade rewards.');
        END IF;
    END IF;

    IF v_has_session AND (
        coalesce(v_session.session_mode, '') IN ('HOST_LOCKED', 'ROOM_CHECKED_IN')
        OR v_session.host_claim_secret IS NOT NULL
        OR coalesce(v_session.is_room_checked_in, false) = true
    ) THEN
        IF v_session.host_claim_secret IS NULL
           OR v_clean_host_secret = ''
           OR v_session.host_claim_secret IS DISTINCT FROM v_clean_host_secret THEN
            RETURN jsonb_build_object('success', false, 'code', 'NOT_VERIFIED_HOST', 'message', 'Only the Verified Table Host can play for bill discounts.');
        END IF;
    END IF;

    DELETE FROM public.arcade_game_runs WHERE expires_at < now() - interval '1 day';

    SELECT count(*)
    INTO v_recent_runs
    FROM public.arcade_game_runs agr
    WHERE lower(agr.hotel_id) = lower(v_clean_hotel_id)
      AND lower(agr.table_id) = lower(v_clean_session_id)
      AND agr.started_at > now() - interval '60 seconds';

    IF v_recent_runs >= 30 THEN
        RETURN jsonb_build_object('success', false, 'code', 'ARCADE_RATE_LIMITED', 'message', 'Too many game attempts started. Please wait a moment.');
    END IF;

    v_run_token := replace(pg_catalog.gen_random_uuid()::text, '-', '')
        || substring(md5(random()::text || clock_timestamp()::text || v_clean_session_id || v_clean_game), 1, 16);

    INSERT INTO public.arcade_game_runs (
        run_token, hotel_id, table_id, game_key, started_at, expires_at
    )
    VALUES (
        v_run_token, v_clean_hotel_id, v_clean_session_id, v_clean_game, now(), now() + interval '4 hours'
    );

    RETURN jsonb_build_object(
        'success', true,
        'code', 'ARCADE_RUN_STARTED',
        'table_id', v_ctx.public_table_id,
        'run_token', v_run_token,
        'game_key', v_clean_game,
        'started_at', now(),
        'min_play_sec', 5
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.start_arcade_session(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.start_arcade_session(text, text, text) TO anon, authenticated, postgres, service_role;

DROP FUNCTION IF EXISTS public.claim_arcade_game_discount(text, integer, text, text);
DROP FUNCTION IF EXISTS public.claim_arcade_game_discount(text, integer, text, text, text);

CREATE OR REPLACE FUNCTION public.claim_arcade_game_discount(
    p_qr_token text DEFAULT ''::text,
    p_requested_pct integer DEFAULT 0,
    p_game_key text DEFAULT ''::text,
    p_run_token text DEFAULT ''::text,
    p_host_secret text DEFAULT ''::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_game text := lower(trim(coalesce(p_game_key, '')));
    v_clean_run_token text := trim(coalesce(p_run_token, ''));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_req_pct integer := coalesce(p_requested_pct, 0);
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_is_room boolean := false;
    v_run record;
    v_rules jsonb := '{}'::jsonb;
    v_raw_cap text := '';
    v_cap_pct integer := 0;
    v_award_pct integer := 0;
    v_existing record;
    v_has_session boolean := false;
    v_final_pct integer := 0;
    v_elapsed_sec numeric := 0;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    IF v_clean_game = '' OR v_clean_game NOT IN ('flappy', 'space', 'snake', 'brick', 'tower', 'hockey', 'arrow', 'rings') THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_GAME_KEY', 'message', 'A valid arcade game key is required.');
    END IF;

    IF v_clean_run_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_RUN_TOKEN', 'message', 'Valid server game run token is required.');
    END IF;

    IF v_req_pct <= 0 OR v_req_pct > 100 THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_DISCOUNT_AMOUNT', 'message', 'Invalid discount claim percentage.');
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    v_clean_hotel_id := v_ctx.real_hotel_id;
    v_clean_session_id := v_ctx.canonical_table_id;

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel_id) || ':' || lower(replace(substring(v_clean_session_id FROM length(v_clean_hotel_id) + 2), '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_existing
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;
    v_has_session := FOUND;

    IF v_has_session AND upper(coalesce(v_existing.payment_status, '')) = 'SUCCESS_PAID' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'SESSION_ALREADY_PAID',
            'message', 'Bill is already settled; discount cannot be changed.'
        );
    END IF;

    IF v_has_session AND v_existing.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'TABLE_ADMIN_LOCKED',
            'message', 'Ordering and arcade rewards are paused for this table. Please ask staff.'
        );
    END IF;

    v_is_room := public._is_hotel_room_unit(v_clean_hotel_id, v_clean_session_id);
    IF v_is_room THEN
        IF NOT v_has_session OR (coalesce(v_existing.is_room_checked_in, false) = false AND coalesce(v_existing.session_mode, '') <> 'ROOM_CHECKED_IN') THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'ROOM_PIN_REQUIRED',
                'message', 'Rooms require 4-digit check-in PIN verification before claiming arcade rewards.'
            );
        END IF;
    END IF;

    IF v_has_session AND (
        coalesce(v_existing.session_mode, '') IN ('HOST_LOCKED', 'ROOM_CHECKED_IN')
        OR v_existing.host_claim_secret IS NOT NULL
        OR coalesce(v_existing.is_room_checked_in, false) = true
    ) THEN
        IF v_existing.host_claim_secret IS NULL
           OR v_clean_host_secret = ''
           OR v_existing.host_claim_secret IS DISTINCT FROM v_clean_host_secret THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'NOT_VERIFIED_HOST',
                'message', 'Only the Verified Table Host can apply arcade discounts to this bill.'
            );
        END IF;
    END IF;

    SELECT *
    INTO v_run
    FROM public.arcade_game_runs agr
    WHERE agr.run_token = v_clean_run_token
    FOR UPDATE;

    IF NOT FOUND
       OR lower(v_run.hotel_id) <> lower(v_clean_hotel_id)
       OR length(v_run.table_id) <= length(v_clean_hotel_id) + 1
       OR lower(left(v_run.table_id, length(v_clean_hotel_id) + 1)) <> lower(v_clean_hotel_id) || '_'
       OR lower(replace(substring(v_run.table_id FROM length(v_clean_hotel_id) + 2), '-', '_'))
          <> lower(replace(substring(v_clean_session_id FROM length(v_clean_hotel_id) + 2), '-', '_'))
       OR lower(v_run.game_key) <> v_clean_game THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_RUN_TOKEN', 'message', 'Game session verification failed.');
    END IF;

    IF v_run.consumed_at IS NOT NULL THEN
        RETURN jsonb_build_object('success', false, 'code', 'RUN_TOKEN_USED', 'message', 'Reward already claimed for this game round.');
    END IF;

    IF v_run.expires_at IS NULL OR v_run.expires_at <= now() THEN
        RETURN jsonb_build_object('success', false, 'code', 'RUN_TOKEN_EXPIRED', 'message', 'Game session expired. Start a fresh round.');
    END IF;

    v_elapsed_sec := extract(epoch from (now() - v_run.started_at));
    IF v_elapsed_sec < 5 THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'MIN_PLAY_TIME_NOT_MET',
            'message', 'Complete a real game round before claiming reward.'
        );
    END IF;

    BEGIN
        SELECT CASE WHEN jsonb_typeof(NULLIF(hc.rules_data::text, '')::jsonb) = 'object' THEN NULLIF(hc.rules_data::text, '')::jsonb ELSE '{}'::jsonb END
        INTO v_rules
        FROM public.hotel_config hc
        WHERE lower(hc.id) = lower(v_clean_hotel_id)
        LIMIT 1;
    EXCEPTION WHEN OTHERS THEN
        v_rules := '{}'::jsonb;
    END;

    v_rules := coalesce(v_rules, '{}'::jsonb);
    v_raw_cap := trim(coalesce(v_rules ->> (v_clean_game || 'Disc'), ''));
    v_cap_pct := CASE WHEN v_raw_cap ~ '^\d+$' THEN v_raw_cap::integer ELSE 0 END;
    v_cap_pct := greatest(0, least(100, coalesce(v_cap_pct, 0)));

    IF v_cap_pct <= 0 THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'GAME_DISCOUNT_DISABLED',
            'message', 'Discounts are currently disabled for this game.'
        );
    END IF;

    v_award_pct := least(v_req_pct, v_cap_pct);

    IF v_has_session THEN
        v_final_pct := greatest(greatest(0, least(100, coalesce(v_existing.discount_claimed, 0))), v_award_pct);
        UPDATE public.table_sessions
        SET discount_claimed = v_final_pct
        WHERE table_id = v_existing.table_id;
    ELSE
        v_final_pct := v_award_pct;
        INSERT INTO public.table_sessions (
            table_id, live_bill, discount_claimed, waiter_bell, payment_status
        )
        VALUES (
            v_clean_session_id, '[]'::jsonb, v_final_pct, false, 'PENDING'
        );
    END IF;

    UPDATE public.arcade_game_runs
    SET consumed_at = now()
    WHERE run_token = v_clean_run_token;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'DISCOUNT_APPLIED',
        'table_id', v_ctx.public_table_id,
        'discount_claimed', v_final_pct,
        'cap_pct', v_cap_pct
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.claim_arcade_game_discount(text, integer, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_arcade_game_discount(text, integer, text, text, text) TO anon, authenticated, postgres, service_role;
