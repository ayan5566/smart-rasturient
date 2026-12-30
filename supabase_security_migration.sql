-- ============================================================================
-- RestroFlow Master Security, Scaling & Table Approval Migration (Single File)
-- Run this script directly in your Supabase Dashboard -> SQL Editor
-- 100% Idempotent: Safe to re-run without conflicts or destroying existing data.
-- ============================================================================

SET local check_function_bodies = off;

-- ----------------------------------------------------------------------------
-- 1. Extend table_sessions, primary key fix, config_version & core indexes
-- ----------------------------------------------------------------------------
ALTER TABLE public.table_sessions
    ADD COLUMN IF NOT EXISTS host_device_id text NULL,
    ADD COLUMN IF NOT EXISTS host_claim_secret text NULL,
    ADD COLUMN IF NOT EXISTS session_mode text NOT NULL DEFAULT 'IDLE',
    ADD COLUMN IF NOT EXISTS pending_device_id text NULL,
    ADD COLUMN IF NOT EXISTS pending_claim_secret text NULL,
    ADD COLUMN IF NOT EXISTS pending_expires_at timestamptz NULL,
    ADD COLUMN IF NOT EXISTS host_verified_at timestamptz NULL,
    ADD COLUMN IF NOT EXISTS is_room_checked_in boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS last_bell_at timestamptz NULL;

-- Replace oversized composite table_sessions_pkey with clean PRIMARY KEY (table_id)
DO $$
DECLARE
    v_pk_cols text[];
BEGIN
    SELECT array_agg(a.attname::text ORDER BY u.ord)
    INTO v_pk_cols
    FROM pg_catalog.pg_constraint c
    CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
    JOIN pg_catalog.pg_attribute a
      ON a.attrelid = c.conrelid AND a.attnum = u.attnum
    WHERE c.conrelid = 'public.table_sessions'::regclass
      AND c.contype = 'p';

    IF v_pk_cols IS DISTINCT FROM ARRAY['table_id']::text[] THEN
        ALTER TABLE public.table_sessions DROP CONSTRAINT IF EXISTS table_sessions_pkey;
        ALTER TABLE public.table_sessions ADD CONSTRAINT table_sessions_pkey PRIMARY KEY (table_id);
    END IF;

    ALTER TABLE public.table_sessions DROP CONSTRAINT IF EXISTS table_sessions_table_id_key;
END $$;

-- Enforce allowed session_mode values cleanly (includes PRE_APPROVED for Admin table start)
DO $$
BEGIN
    ALTER TABLE public.table_sessions DROP CONSTRAINT IF EXISTS table_sessions_session_mode_check;
    ALTER TABLE public.table_sessions
        ADD CONSTRAINT table_sessions_session_mode_check
        CHECK ((session_mode = ANY (ARRAY['IDLE'::text, 'PRE_APPROVED'::text, 'WAITING_APPROVAL'::text, 'HOST_LOCKED'::text, 'ROOM_CHECKED_IN'::text])));
END $$;

-- config_version column & auto-increment trigger on hotel_config
ALTER TABLE public.hotel_config
    ADD COLUMN IF NOT EXISTS config_version bigint NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION public.bump_hotel_config_version()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
BEGIN
    IF (NEW.menu_data IS DISTINCT FROM OLD.menu_data)
       OR (NEW.tax_data IS DISTINCT FROM OLD.tax_data)
       OR (NEW.rules_data IS DISTINCT FROM OLD.rules_data)
       OR (NEW.floors_data IS DISTINCT FROM OLD.floors_data)
       OR (NEW.hotel_name IS DISTINCT FROM OLD.hotel_name) THEN
        NEW.config_version := coalesce(OLD.config_version, 1) + 1;
    ELSE
        NEW.config_version := coalesce(OLD.config_version, 1);
    END IF;
    RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS trg_bump_hotel_config_version ON public.hotel_config;
CREATE TRIGGER trg_bump_hotel_config_version
    BEFORE UPDATE ON public.hotel_config
    FOR EACH ROW
    EXECUTE FUNCTION public.bump_hotel_config_version();

REVOKE ALL ON FUNCTION public.bump_hotel_config_version() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bump_hotel_config_version() TO postgres, service_role;

-- Non-duplicate high-traffic indexes (QR, Invoice, KDS, Validation)
CREATE INDEX IF NOT EXISTS idx_hotel_config_lower_id
    ON public.hotel_config USING btree (lower(id));

CREATE INDEX IF NOT EXISTS idx_table_sessions_lower_table_id_pattern
    ON public.table_sessions USING btree (lower(table_id) text_pattern_ops);

CREATE INDEX IF NOT EXISTS idx_table_sessions_open_sessions
    ON public.table_sessions USING btree (lower(table_id) text_pattern_ops, session_mode)
    WHERE (payment_status <> 'SUCCESS_PAID'::text);

CREATE INDEX IF NOT EXISTS idx_active_orders_lower_hotel_created
    ON public.active_orders USING btree (lower(hotel_id), created_at DESC);

CREATE INDEX IF NOT EXISTS idx_active_orders_lower_hotel_open
    ON public.active_orders USING btree (lower(hotel_id), status, created_at DESC)
    WHERE (status <> ALL (ARRAY['CANCELLED'::text, 'COMPLETED'::text]));

CREATE INDEX IF NOT EXISTS idx_active_orders_lower_hotel_table_recent
    ON public.active_orders USING btree (lower(hotel_id), lower(table_id), created_at DESC)
    WHERE (status <> 'CANCELLED'::text);

CREATE INDEX IF NOT EXISTS idx_order_items_order_id
    ON public.order_items USING btree (order_id);

CREATE INDEX IF NOT EXISTS idx_room_access_pins_lower_hotel_table
    ON public.room_access_pins USING btree (lower(hotel_id), lower(table_id));

CREATE INDEX IF NOT EXISTS idx_blocked_order_devices_lower_active
    ON public.blocked_order_devices USING btree (lower(hotel_id), device_id, blocked_until DESC);

CREATE INDEX IF NOT EXISTS idx_subscriptions_lower_id
    ON public.subscriptions USING btree (lower(id));

-- Lightweight Server Time Sync RPC (prevents skewed PC clocks expiring timers)
DROP FUNCTION IF EXISTS public.get_server_time();

CREATE OR REPLACE FUNCTION public.get_server_time()
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
    SELECT jsonb_build_object('success', true, 'server_time', now());
$function$;

REVOKE ALL ON FUNCTION public.get_server_time() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_server_time() TO anon, authenticated, postgres, service_role;

-- Ensure Realtime UPDATE/DELETE payloads include full row context (needed for WAITING_APPROVAL -> PENDING KDS transition)
ALTER TABLE public.active_orders REPLICA IDENTITY FULL;
ALTER TABLE public.table_sessions REPLICA IDENTITY FULL;

-- Optional fallback unit_price on order_items so approve_pending_first_order can price items
-- even when hotel_config.menu_data has not been persisted yet (e.g., default demo menu).
ALTER TABLE public.order_items
    ADD COLUMN IF NOT EXISTS unit_price numeric NULL;

-- ----------------------------------------------------------------------------
-- 2. Private Table: room_access_pins (Strict RLS - Zero-Leak Design)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.room_access_pins (
    table_id text PRIMARY KEY,
    hotel_id text NOT NULL,
    pin_last4 text NOT NULL,
    guest_name text NULL,
    failed_attempts integer NOT NULL DEFAULT 0,
    locked_until timestamptz NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_room_access_pins_hotel_id
    ON public.room_access_pins (lower(hotel_id));

ALTER TABLE public.room_access_pins ENABLE ROW LEVEL SECURITY;

-- Completely DENY SELECT / INSERT / UPDATE / DELETE for public anon role
REVOKE ALL ON public.room_access_pins FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.room_access_pins TO authenticated;

DROP POLICY IF EXISTS "Deny anon read on room_access_pins" ON public.room_access_pins;
DROP POLICY IF EXISTS "Admin full access to own room_access_pins" ON public.room_access_pins;
DROP POLICY IF EXISTS "Owner manage own room_access_pins" ON public.room_access_pins;

CREATE POLICY "Owner manage own room_access_pins"
    ON public.room_access_pins
    FOR ALL
    TO authenticated
    USING (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')))
    WITH CHECK (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')));

-- ----------------------------------------------------------------------------
-- 3. Spam-Guard Table: blocked_order_devices
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.blocked_order_devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hotel_id text NOT NULL,
    device_id text NOT NULL,
    blocked_until timestamptz NOT NULL,
    reason text NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT blocked_order_devices_hotel_device_unique UNIQUE (hotel_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_blocked_order_devices_lookup
    ON public.blocked_order_devices (lower(hotel_id), device_id, blocked_until);

ALTER TABLE public.blocked_order_devices ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.blocked_order_devices FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.blocked_order_devices TO authenticated;

DROP POLICY IF EXISTS "Admin full access to own blocked_order_devices" ON public.blocked_order_devices;
DROP POLICY IF EXISTS "Owner manage own blocked_order_devices" ON public.blocked_order_devices;

CREATE POLICY "Owner manage own blocked_order_devices"
    ON public.blocked_order_devices
    FOR ALL
    TO authenticated
    USING (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')))
    WITH CHECK (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')));

-- ----------------------------------------------------------------------------
-- 3B. Secret Per-Table QR Token Vault (Zero-Leak Design + 2-Layer IDOR Lock)
--     Maps each hotel table/room to an unguessable secret qr_token.
--     Anon cannot SELECT/enumerate tokens directly; resolution & mutations go
--     strictly through SECURITY DEFINER RPCs validating p_qr_token.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.table_qr_tokens (
    table_id text PRIMARY KEY,
    hotel_id text NOT NULL,
    floor_name text NOT NULL DEFAULT '',
    unit_id text NOT NULL DEFAULT '',
    qr_token text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT table_qr_tokens_token_nonempty CHECK (length(trim(qr_token)) >= 16)
);

DO $$
DECLARE
    v_dup record;
BEGIN
    FOR v_dup IN
        SELECT ctid
        FROM (
            SELECT ctid,
                   row_number() OVER (PARTITION BY qr_token ORDER BY updated_at DESC NULLS LAST, table_id ASC) AS rn
            FROM public.table_qr_tokens
        ) s
        WHERE s.rn > 1
    LOOP
        UPDATE public.table_qr_tokens
        SET qr_token = replace(gen_random_uuid()::text, '-', '')
            || substring(md5(random()::text || clock_timestamp()::text || v_dup.ctid::text), 1, 16),
            updated_at = now()
        WHERE ctid = v_dup.ctid;
    END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_table_qr_tokens_global_token
    ON public.table_qr_tokens (qr_token);

CREATE UNIQUE INDEX IF NOT EXISTS idx_table_qr_tokens_hotel_token
    ON public.table_qr_tokens (lower(hotel_id), qr_token);

CREATE INDEX IF NOT EXISTS idx_table_qr_tokens_hotel_table
    ON public.table_qr_tokens (lower(hotel_id), lower(table_id));

ALTER TABLE public.table_qr_tokens ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.table_qr_tokens FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.table_qr_tokens TO authenticated;

DROP POLICY IF EXISTS "Owner manage own table_qr_tokens" ON public.table_qr_tokens;
CREATE POLICY "Owner manage own table_qr_tokens"
    ON public.table_qr_tokens
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', ''))
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', ''))
    );

-- ----------------------------------------------------------------------------
-- 3B-2. Server-Issued Single-Use Arcade Run Vault
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.arcade_game_runs (
    run_token text PRIMARY KEY,
    hotel_id text NOT NULL,
    table_id text NOT NULL,
    game_key text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '4 hours'),
    consumed_at timestamptz NULL
);

CREATE INDEX IF NOT EXISTS idx_arcade_game_runs_lookup
    ON public.arcade_game_runs (lower(hotel_id), lower(table_id), started_at DESC);

ALTER TABLE public.arcade_game_runs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.arcade_game_runs FROM PUBLIC, anon, authenticated;

-- Internal helper: opaque public hotel scope ID (never exposes admin login email)
DROP FUNCTION IF EXISTS public._public_hotel_id(text);
CREATE OR REPLACE FUNCTION public._public_hotel_id(
    p_real_hotel_id text
)
RETURNS text
LANGUAGE sql
IMMUTABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT 'rfh_' || substring(md5(lower(trim(coalesce(p_real_hotel_id, '')))), 1, 24);
$$;

REVOKE ALL ON FUNCTION public._public_hotel_id(text) FROM PUBLIC, anon, authenticated;

-- Internal helper: resolves hotel + canonical table exclusively from global unique qr_token
DROP FUNCTION IF EXISTS public._resolve_qr_token_context(text);
CREATE OR REPLACE FUNCTION public._resolve_qr_token_context(
    p_qr_token text
)
RETURNS TABLE (
    real_hotel_id text,
    canonical_table_id text,
    token_table_id text,
    table_key text,
    floor_name text,
    unit_id text,
    public_hotel_id text,
    public_table_id text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_token text := trim(coalesce(p_qr_token, ''));
    v_token_row record;
    v_suffix text := '';
    v_session_table_id text := '';
    v_canon text := '';
    v_key text := '';
    v_pub_hotel text := '';
BEGIN
    IF v_token = '' THEN
        RETURN;
    END IF;

    SELECT t.*
    INTO v_token_row
    FROM public.table_qr_tokens t
    WHERE t.qr_token = v_token
    LIMIT 1;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF length(v_token_row.table_id) > length(v_token_row.hotel_id) + 1
       AND lower(left(v_token_row.table_id, length(v_token_row.hotel_id) + 1)) = lower(v_token_row.hotel_id) || '_' THEN
        v_suffix := substring(v_token_row.table_id FROM length(v_token_row.hotel_id) + 2);
    ELSE
        v_suffix := v_token_row.table_id;
    END IF;

    IF trim(coalesce(v_token_row.floor_name, '')) <> '' AND trim(coalesce(v_token_row.unit_id, '')) <> '' THEN
        v_key := trim(v_token_row.floor_name) || '_' || trim(v_token_row.unit_id);
    ELSE
        v_key := v_suffix;
    END IF;

    SELECT ts.table_id
    INTO v_session_table_id
    FROM public.table_sessions ts
    WHERE length(ts.table_id) > length(v_token_row.hotel_id) + 1
      AND lower(left(ts.table_id, length(v_token_row.hotel_id) + 1)) = lower(v_token_row.hotel_id) || '_'
      AND (
          lower(ts.table_id) = lower(v_token_row.table_id)
          OR lower(replace(substring(ts.table_id FROM length(v_token_row.hotel_id) + 2), '-', '_'))
             = lower(replace(v_suffix, '-', '_'))
      )
    ORDER BY (lower(ts.table_id) = lower(v_token_row.table_id)) DESC
    LIMIT 1;

    v_canon := coalesce(nullif(v_session_table_id, ''), v_token_row.table_id);
    v_pub_hotel := public._public_hotel_id(v_token_row.hotel_id);

    RETURN QUERY SELECT
        v_token_row.hotel_id,
        v_canon,
        v_token_row.table_id,
        v_key,
        coalesce(v_token_row.floor_name, ''),
        coalesce(v_token_row.unit_id, ''),
        v_pub_hotel,
        v_pub_hotel || '_' || v_key;
END;
$$;

REVOKE ALL ON FUNCTION public._resolve_qr_token_context(text) FROM PUBLIC, anon, authenticated;

-- Internal token check helper used by SECURITY DEFINER customer RPCs
DROP FUNCTION IF EXISTS public._verify_table_qr_token(text, text, text);
CREATE OR REPLACE FUNCTION public._verify_table_qr_token(
    p_hotel_id text,
    p_table_id text,
    p_qr_token text
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_hotel text := trim(coalesce(p_hotel_id, ''));
    v_table text := trim(coalesce(p_table_id, ''));
    v_token text := trim(coalesce(p_qr_token, ''));
    v_matched boolean := false;
BEGIN
    IF v_hotel = '' OR v_table = '' OR v_token = '' THEN
        RETURN false;
    END IF;

    IF length(v_table) <= length(v_hotel) + 1
       OR lower(left(v_table, length(v_hotel) + 1)) <> lower(v_hotel) || '_' THEN
        RETURN false;
    END IF;

    SELECT true
    INTO v_matched
    FROM public.table_qr_tokens t
    WHERE lower(t.hotel_id) = lower(v_hotel)
      AND t.qr_token = v_token
      AND length(t.table_id) > length(t.hotel_id) + 1
      AND lower(left(t.table_id, length(t.hotel_id) + 1)) = lower(t.hotel_id) || '_'
      AND (
          lower(t.table_id) = lower(v_table)
          OR lower(replace(substring(t.table_id FROM length(t.hotel_id) + 2), '-', '_'))
             = lower(replace(substring(v_table FROM length(v_hotel) + 2), '-', '_'))
      )
    LIMIT 1;

    RETURN coalesce(v_matched, false);
END;
$$;

REVOKE ALL ON FUNCTION public._verify_table_qr_token(text, text, text) FROM PUBLIC, anon, authenticated;

-- Internal helper: detects whether a table/unit belongs to a hotel Room section
DROP FUNCTION IF EXISTS public._is_hotel_room_unit(text, text);
CREATE OR REPLACE FUNCTION public._is_hotel_room_unit(
    p_hotel_id text,
    p_table_id text
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_clean_table text := trim(coalesce(p_table_id, ''));
    v_suffix text := '';
    v_token_row record;
    v_floor text := '';
    v_unit text := '';
    v_floor_elem jsonb;
    v_tbl_elem jsonb;
    v_f_name text;
    v_f_type text;
    v_t_id text;
BEGIN
    IF v_clean_hotel = '' OR v_clean_table = '' THEN
        RETURN false;
    END IF;

    IF length(v_clean_table) > length(v_clean_hotel) + 1
       AND lower(left(v_clean_table, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_' THEN
        v_suffix := substring(v_clean_table FROM length(v_clean_hotel) + 2);
    ELSE
        RETURN false;
    END IF;

    -- 1. Existing PIN record always marks a Room unit
    IF EXISTS (
        SELECT 1
        FROM public.room_access_pins rap
        WHERE lower(rap.hotel_id) = lower(v_clean_hotel)
          AND length(rap.table_id) > length(v_clean_hotel) + 1
          AND lower(left(rap.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
          AND (
              lower(rap.table_id) = lower(v_clean_table)
              OR lower(replace(substring(rap.table_id FROM length(v_clean_hotel) + 2), '-', '_'))
                 = lower(replace(v_suffix, '-', '_'))
          )
    ) THEN
        RETURN true;
    END IF;

    -- 2. Resolve canonical floor/unit from table_qr_tokens if available
    SELECT t.floor_name, t.unit_id
    INTO v_token_row
    FROM public.table_qr_tokens t
    WHERE lower(t.hotel_id) = lower(v_clean_hotel)
      AND length(t.table_id) > length(v_clean_hotel) + 1
      AND lower(left(t.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
      AND (
          lower(t.table_id) = lower(v_clean_table)
          OR lower(replace(substring(t.table_id FROM length(v_clean_hotel) + 2), '-', '_'))
             = lower(replace(v_suffix, '-', '_'))
      )
    LIMIT 1;

    IF FOUND THEN
        v_floor := trim(coalesce(v_token_row.floor_name, ''));
        v_unit := trim(coalesce(v_token_row.unit_id, ''));
    END IF;

    IF v_unit = '' AND position('_' IN v_suffix) > 0 THEN
        v_unit := trim(substring(v_suffix FROM '([^_]+)$'));
    ELSIF v_unit = '' THEN
        v_unit := trim(v_suffix);
    END IF;

    -- 3. Explicit unit naming pattern (R101, _R101, -R101)
    IF v_unit ~* '^r\d+$' OR v_suffix ~* '(^|[_-])r\d+$' THEN
        RETURN true;
    END IF;

    -- 4. Inspect hotel_config.floors_data sectionType / floor metadata
    BEGIN
        FOR v_floor_elem IN
            SELECT elem
            FROM public.hotel_config hc,
                 jsonb_array_elements(
                     CASE
                         WHEN jsonb_typeof(NULLIF(hc.floors_data::text, '')::jsonb) = 'array'
                             THEN NULLIF(hc.floors_data::text, '')::jsonb
                         ELSE '[]'::jsonb
                     END
                 ) AS elem
            WHERE lower(hc.id) = lower(v_clean_hotel)
        LOOP
            v_f_name := trim(coalesce(v_floor_elem ->> 'floorName', ''));
            v_f_type := upper(trim(coalesce(v_floor_elem ->> 'sectionType', '')));

            IF v_f_name <> '' AND (
                (v_floor <> '' AND lower(replace(v_f_name, '-', '_')) = lower(replace(v_floor, '-', '_')))
                OR lower(replace(v_suffix, '-', '_')) LIKE lower(replace(v_f_name, '-', '_')) || '\_%' ESCAPE '\'
            ) THEN
                IF v_f_type = 'ROOM' THEN
                    RETURN true;
                ELSIF v_f_type = 'TABLE' THEN
                    RETURN false;
                ELSIF lower(v_f_name) ~ '(room|wing|stay|suite)' THEN
                    RETURN true;
                END IF;
            END IF;

            IF jsonb_typeof(v_floor_elem -> 'tables') = 'array' THEN
                FOR v_tbl_elem IN
                    SELECT tbl FROM jsonb_array_elements(v_floor_elem -> 'tables') AS tbl
                LOOP
                    v_t_id := trim(coalesce(v_tbl_elem ->> 'id', ''));
                    IF v_t_id <> '' AND (
                        lower(replace(v_f_name || '_' || v_t_id, '-', '_')) = lower(replace(v_suffix, '-', '_'))
                        OR (v_f_name = '' AND lower(replace(v_t_id, '-', '_')) = lower(replace(v_suffix, '-', '_')))
                    ) THEN
                        IF v_f_type = 'ROOM'
                           OR v_t_id ~* '^r\d+$'
                           OR lower(v_f_name) ~ '(room|wing|stay|suite)' THEN
                            RETURN true;
                        END IF;
                    END IF;
                END LOOP;
            END IF;
        END LOOP;
    EXCEPTION WHEN OTHERS THEN
        NULL;
    END;

    -- 5. Fallback floor keyword check matching client isRoomUnit()
    IF lower(v_floor) ~ '(room|wing|stay|suite)' OR lower(v_suffix) ~ '(room|wing|stay|suite)' THEN
        RETURN true;
    END IF;

    RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION public._is_hotel_room_unit(text, text) FROM PUBLIC, anon, authenticated;

-- Internal helper: redacts host/pending device IDs, claim secrets, and raw hotel email table_id
DROP FUNCTION IF EXISTS public._safe_customer_session_json(public.table_sessions, text);
DROP FUNCTION IF EXISTS public._safe_customer_session_json(public.table_sessions, text, text);
CREATE OR REPLACE FUNCTION public._safe_customer_session_json(
    p_session public.table_sessions,
    p_host_secret text DEFAULT '',
    p_public_table_id text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_secret text := trim(coalesce(p_host_secret, ''));
    v_public_table text := trim(coalesce(p_public_table_id, ''));
    v_is_admin_locked boolean;
    v_has_host boolean;
    v_is_caller_host boolean;
    v_has_pending boolean;
    v_is_caller_pending boolean;
    v_is_pre_approved boolean;
BEGIN
    IF p_session.table_id IS NULL THEN
        RETURN NULL;
    END IF;

    v_is_admin_locked := (coalesce(p_session.host_device_id, '') = 'ADMIN_LOCKED');
    v_has_host := (
        NOT v_is_admin_locked
        AND nullif(trim(coalesce(p_session.host_device_id, '')), '') IS NOT NULL
    );
    v_is_caller_host := (
        v_has_host
        AND v_secret <> ''
        AND p_session.host_claim_secret IS NOT NULL
        AND p_session.host_claim_secret = v_secret
    );
    v_has_pending := (
        NOT v_is_admin_locked
        AND coalesce(p_session.session_mode, 'IDLE') = 'WAITING_APPROVAL'
        AND nullif(trim(coalesce(p_session.pending_device_id, '')), '') IS NOT NULL
        AND p_session.pending_expires_at IS NOT NULL
        AND p_session.pending_expires_at > now()
    );
    v_is_caller_pending := (
        v_has_pending
        AND v_secret <> ''
        AND p_session.pending_claim_secret IS NOT NULL
        AND p_session.pending_claim_secret = v_secret
    );
    v_is_pre_approved := (
        NOT v_is_admin_locked
        AND NOT v_has_host
        AND upper(coalesce(p_session.payment_status, '')) <> 'SUCCESS_PAID'
        AND coalesce(p_session.is_room_checked_in, false) = false
        AND coalesce(p_session.session_mode, 'IDLE') = 'PRE_APPROVED'
    );

    RETURN (
        to_jsonb(p_session)
        - 'host_device_id'
        - 'pending_device_id'
        - 'host_claim_secret'
        - 'pending_claim_secret'
        - 'table_id'
    ) || jsonb_build_object(
        'table_id', CASE
            WHEN v_public_table <> '' THEN v_public_table
            ELSE 'rfh_table_' || substring(md5(p_session.table_id), 1, 12)
        END,
        'has_host', v_has_host,
        'is_admin_locked', v_is_admin_locked,
        'is_caller_host', v_is_caller_host,
        'has_pending', v_has_pending,
        'is_caller_pending', v_is_caller_pending,
        'is_pre_approved', v_is_pre_approved
    );
END;
$function$;

REVOKE ALL ON FUNCTION public._safe_customer_session_json(public.table_sessions, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public._safe_customer_session_json(public.table_sessions, text, text) TO postgres, service_role;

-- Server-Side Totals & Tax Recalculation Helper
DROP FUNCTION IF EXISTS public._calculate_server_bill_totals(text, jsonb, numeric);

CREATE OR REPLACE FUNCTION public._calculate_server_bill_totals(
    p_hotel_id text,
    p_bill jsonb,
    p_discount_pct numeric DEFAULT 0
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_subtotal numeric := 0;
    v_disc_pct numeric := least(100, greatest(0, coalesce(p_discount_pct, 0)));
    v_disc_val numeric := 0;
    v_taxable numeric := 0;
    v_raw_tax text := '';
    v_tax jsonb := '{}'::jsonb;
    v_cgst_rate numeric := 0;
    v_sgst_rate numeric := 0;
    v_service_rate numeric := 0;
    v_cgst_amt numeric := 0;
    v_sgst_amt numeric := 0;
    v_service_amt numeric := 0;
    v_grand_total numeric := 0;
BEGIN
    IF jsonb_typeof(p_bill) = 'array' THEN
        SELECT coalesce(sum(
            greatest(
                0,
                CASE
                    WHEN trim(coalesce(elem ->> 'price', '')) ~ '^\d+(\.\d+)?$'
                        THEN (elem ->> 'price')::numeric
                    ELSE 0
                END
            )
            * greatest(
                0,
                CASE
                    WHEN trim(coalesce(elem ->> 'qty', '')) ~ '^\d+(\.\d+)?$'
                        THEN (elem ->> 'qty')::numeric
                    ELSE 0
                END
            )
        ), 0)
        INTO v_subtotal
        FROM jsonb_array_elements(p_bill) AS elem;
    END IF;

    v_subtotal := round(v_subtotal, 2);
    v_disc_val := round(v_subtotal * (v_disc_pct / 100.0), 2);
    v_taxable := greatest(0, round(v_subtotal - (v_subtotal * (v_disc_pct / 100.0)), 4));

    SELECT hc.tax_data::text
    INTO v_raw_tax
    FROM public.hotel_config hc
    WHERE lower(hc.id) = lower(trim(coalesce(p_hotel_id, '')))
    LIMIT 1;

    BEGIN
        v_tax := coalesce(nullif(trim(coalesce(v_raw_tax, '')), '')::jsonb, '{}'::jsonb);
    EXCEPTION WHEN OTHERS THEN
        v_tax := '{}'::jsonb;
    END;

    IF jsonb_typeof(v_tax) = 'object' THEN
        IF lower(trim(coalesce(v_tax ->> 'cgstActive', 'false'))) = 'true'
           AND trim(coalesce(v_tax ->> 'cgstRate', '')) ~ '^\d+(\.\d+)?$' THEN
            v_cgst_rate := greatest(0, (v_tax ->> 'cgstRate')::numeric);
        END IF;

        IF lower(trim(coalesce(v_tax ->> 'sgstActive', 'false'))) = 'true'
           AND trim(coalesce(v_tax ->> 'sgstRate', '')) ~ '^\d+(\.\d+)?$' THEN
            v_sgst_rate := greatest(0, (v_tax ->> 'sgstRate')::numeric);
        END IF;

        IF lower(trim(coalesce(v_tax ->> 'serviceActive', 'false'))) = 'true'
           AND trim(coalesce(v_tax ->> 'serviceRate', '')) ~ '^\d+(\.\d+)?$' THEN
            v_service_rate := greatest(0, (v_tax ->> 'serviceRate')::numeric);
        END IF;
    END IF;

    v_cgst_amt := v_taxable * (v_cgst_rate / 100.0);
    v_sgst_amt := v_taxable * (v_sgst_rate / 100.0);
    v_service_amt := v_taxable * (v_service_rate / 100.0);
    v_grand_total := greatest(0, round(v_taxable + v_cgst_amt + v_sgst_amt + v_service_amt, 0));

    RETURN jsonb_build_object(
        'subtotal', v_subtotal,
        'discount_rate', v_disc_pct,
        'discount_value', v_disc_val,
        'cgst', round(v_cgst_amt, 2),
        'sgst', round(v_sgst_amt, 2),
        'service', round(v_service_amt, 2),
        'grand_total', v_grand_total
    );
END;
$function$;

REVOKE ALL ON FUNCTION public._calculate_server_bill_totals(text, jsonb, numeric) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public._calculate_server_bill_totals(text, jsonb, numeric) TO postgres, service_role;

-- Internal helper: fail-closed menu item, stock, size, price & IST TIMED validator
DROP FUNCTION IF EXISTS public._resolve_validated_menu_item_price(text, text, text, boolean);
DROP FUNCTION IF EXISTS public._resolve_validated_menu_item_price(text, text, text, boolean, numeric);
CREATE OR REPLACE FUNCTION public._resolve_validated_menu_item_price(
    p_hotel_id text,
    p_dish_name text,
    p_size text,
    p_enforce_schedule boolean DEFAULT true,
    p_expected_unit_price numeric DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_hotel text := trim(coalesce(p_hotel_id, ''));
    v_dish text := trim(coalesce(p_dish_name, ''));
    v_size_upper text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_size_lower text := lower(v_size_upper);
    v_item jsonb := NULL;
    v_raw_menu text;
    v_raw_rules text;
    v_config_version bigint := 1;
    v_menu_json jsonb;
    v_rules_json jsonb := '{}'::jsonb;
    v_tz text := 'Asia/Kolkata';
    v_candidate_tz text := '';
    v_local_time time;
    v_sched_mode text;
    v_start_raw text;
    v_end_raw text;
    v_sh integer;
    v_sm integer;
    v_eh integer;
    v_em integer;
    v_start_time time;
    v_end_time time;
    v_active_flag text;
    v_raw_price text;
    v_unit_price numeric;
    v_canon_dish text;
BEGIN
    IF v_hotel = '' OR v_dish = '' THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'INVALID_INPUT',
            'message', 'Missing hotel or dish identifier.',
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    IF v_size_lower NOT IN ('s', 'm', 'l') THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'INVALID_SIZE_OR_PRICE',
            'item_name', v_dish,
            'message', 'Requested dish size is invalid.',
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    SELECT hc.menu_data::text, hc.rules_data::text, coalesce(hc.config_version, 1)
    INTO v_raw_menu, v_raw_rules, v_config_version
    FROM public.hotel_config hc
    WHERE lower(hc.id) = lower(v_hotel)
    LIMIT 1;

    IF NOT FOUND OR nullif(trim(coalesce(v_raw_menu, '')), '') IS NULL THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'DISH_NOT_FOUND',
            'item_name', v_dish,
            'message', 'Restaurant menu is not configured yet.',
            'config_version', coalesce(v_config_version, 1),
            'server_time', now()
        );
    END IF;

    BEGIN
        v_menu_json := v_raw_menu::jsonb;
    EXCEPTION WHEN OTHERS THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'DISH_NOT_FOUND',
            'item_name', v_dish,
            'message', 'Restaurant menu configuration is invalid.',
            'config_version', v_config_version,
            'server_time', now()
        );
    END;

    IF jsonb_typeof(v_menu_json) <> 'array' THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'DISH_NOT_FOUND',
            'item_name', v_dish,
            'message', 'Restaurant menu is empty.',
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    BEGIN
        v_rules_json := coalesce(nullif(trim(coalesce(v_raw_rules, '')), '')::jsonb, '{}'::jsonb);
    EXCEPTION WHEN OTHERS THEN
        v_rules_json := '{}'::jsonb;
    END;

    IF jsonb_typeof(v_rules_json) = 'object' THEN
        v_candidate_tz := trim(coalesce(v_rules_json ->> 'timezone', ''));
        IF v_candidate_tz <> '' AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_timezone_names tz WHERE tz.name = v_candidate_tz
        ) THEN
            v_tz := v_candidate_tz;
        END IF;
    END IF;

    SELECT elem
    INTO v_item
    FROM jsonb_array_elements(v_menu_json) AS cat,
         jsonb_array_elements(
             CASE WHEN jsonb_typeof(cat -> 'items') = 'array' THEN cat -> 'items' ELSE '[]'::jsonb END
         ) AS elem
    WHERE lower(trim(coalesce(elem ->> 'name', ''))) = lower(v_dish)
    LIMIT 1;

    IF v_item IS NULL THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'DISH_NOT_FOUND',
            'item_name', v_dish,
            'message', format('"%s" is no longer on the menu.', v_dish),
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    v_canon_dish := coalesce(nullif(trim(coalesce(v_item ->> 'name', '')), ''), v_dish);

    IF coalesce(p_enforce_schedule, true) THEN
        IF (v_item ? 'inStock') AND lower(trim(coalesce(v_item ->> 'inStock', 'true'))) = 'false' THEN
            RETURN jsonb_build_object(
                'ok', false,
                'code', 'ITEM_OUT_OF_STOCK',
                'item_name', v_canon_dish,
                'message', format('"%s" is currently out of stock.', v_canon_dish),
                'config_version', v_config_version,
                'server_time', now()
            );
        END IF;

        v_sched_mode := upper(trim(coalesce(v_item ->> 'scheduleMode', 'FOREVER')));
        IF v_sched_mode = 'TIMED' THEN
            v_local_time := (now() AT TIME ZONE v_tz)::time;
            v_start_raw := trim(coalesce(v_item ->> 'startTime', '09:00'));
            v_end_raw := trim(coalesce(v_item ->> 'endTime', '22:00'));

            IF v_start_raw ~ '^\d{1,2}:\d{2}$' THEN
                v_sh := split_part(v_start_raw, ':', 1)::integer;
                v_sm := split_part(v_start_raw, ':', 2)::integer;
                IF v_sh BETWEEN 0 AND 23 AND v_sm BETWEEN 0 AND 59 THEN
                    v_start_time := make_time(v_sh, v_sm, 0);
                ELSE
                    v_start_time := make_time(9, 0, 0);
                END IF;
            ELSE
                v_start_time := make_time(9, 0, 0);
            END IF;

            IF v_end_raw ~ '^\d{1,2}:\d{2}$' THEN
                v_eh := split_part(v_end_raw, ':', 1)::integer;
                v_em := split_part(v_end_raw, ':', 2)::integer;
                IF v_eh BETWEEN 0 AND 23 AND v_em BETWEEN 0 AND 59 THEN
                    v_end_time := make_time(v_eh, v_em, 0);
                ELSE
                    v_end_time := make_time(22, 0, 0);
                END IF;
            ELSE
                v_end_time := make_time(22, 0, 0);
            END IF;

            IF v_start_time < v_end_time THEN
                IF v_local_time < v_start_time OR v_local_time >= v_end_time THEN
                    RETURN jsonb_build_object(
                        'ok', false,
                        'code', 'ITEM_UNAVAILABLE_TIMED',
                        'item_name', v_canon_dish,
                        'message', format('"%s" is only available between %s and %s.', v_canon_dish, v_start_raw, v_end_raw),
                        'config_version', v_config_version,
                        'server_time', now()
                    );
                END IF;
            ELSIF v_start_time > v_end_time THEN
                IF v_local_time < v_start_time AND v_local_time >= v_end_time THEN
                    RETURN jsonb_build_object(
                        'ok', false,
                        'code', 'ITEM_UNAVAILABLE_TIMED',
                        'item_name', v_canon_dish,
                        'message', format('"%s" is only available between %s and %s.', v_canon_dish, v_start_raw, v_end_raw),
                        'config_version', v_config_version,
                        'server_time', now()
                    );
                END IF;
            ELSE
                RETURN jsonb_build_object(
                    'ok', false,
                    'code', 'ITEM_UNAVAILABLE_TIMED',
                    'item_name', v_canon_dish,
                    'message', format('"%s" has no active serving window right now.', v_canon_dish),
                    'config_version', v_config_version,
                    'server_time', now()
                );
            END IF;
        END IF;

        v_active_flag := lower(trim(coalesce(v_item ->> (v_size_lower || 'Active'), 'false')));
        IF v_active_flag <> 'true' THEN
            RETURN jsonb_build_object(
                'ok', false,
                'code', 'ITEM_SIZE_UNAVAILABLE',
                'item_name', v_canon_dish,
                'message', format('Size %s for "%s" is not active right now.', v_size_upper, v_canon_dish),
                'config_version', v_config_version,
                'server_time', now()
            );
        END IF;
    END IF;

    v_raw_price := trim(coalesce(v_item ->> v_size_lower, ''));
    IF v_raw_price !~ '^\d+(\.\d+)?$' THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'INVALID_SIZE_OR_PRICE',
            'item_name', v_canon_dish,
            'message', format('Invalid menu price for "%s" (%s).', v_canon_dish, v_size_upper),
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    v_unit_price := v_raw_price::numeric;
    IF v_unit_price <= 0 OR v_unit_price > 100000 THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'INVALID_SIZE_OR_PRICE',
            'item_name', v_canon_dish,
            'message', format('Menu price for "%s" must be greater than zero.', v_canon_dish),
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    IF p_expected_unit_price IS NOT NULL
       AND abs(p_expected_unit_price - v_unit_price) > 0.01 THEN
        RETURN jsonb_build_object(
            'ok', false,
            'code', 'PRICE_MISMATCH',
            'item_name', v_canon_dish,
            'expected_price', v_unit_price,
            'submitted_price', p_expected_unit_price,
            'message', format('Price for "%s" (%s) updated to Rs.%s.', v_canon_dish, v_size_upper, trim(to_char(v_unit_price, 'FM999999990.##'))),
            'config_version', v_config_version,
            'server_time', now()
        );
    END IF;

    RETURN jsonb_build_object(
        'ok', true,
        'dish_name', v_canon_dish,
        'size', v_size_upper,
        'unit_price', v_unit_price,
        'config_version', v_config_version,
        'server_time', now()
    );
END;
$function$;

REVOKE ALL ON FUNCTION public._resolve_validated_menu_item_price(text, text, text, boolean, numeric) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public._resolve_validated_menu_item_price(text, text, text, boolean, numeric) TO postgres, service_role;

-- ----------------------------------------------------------------------------
-- 3B-3. Customer Config Reader RPC: get_customer_hotel_config
--       Resolves strictly from p_qr_token; returns opaque public hotel_id (zero email leak).
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.get_customer_hotel_config(text);
DROP FUNCTION IF EXISTS public.get_customer_hotel_config(text, text);
CREATE OR REPLACE FUNCTION public.get_customer_hotel_config(
    p_qr_token text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_ctx record;
    v_cfg record;
    v_menu jsonb := '[]'::jsonb;
    v_tax jsonb := '{}'::jsonb;
    v_raw_rules jsonb := '{}'::jsonb;
    v_safe_rules jsonb := '{}'::jsonb;
    v_raw_floors jsonb := '[]'::jsonb;
    v_safe_floors jsonb := '[]'::jsonb;
    v_floor_elem jsonb;
    v_safe_tables jsonb;
    v_tbl_elem jsonb;
    v_tbl_obj jsonb;
    v_rule_keys text[] := ARRAY[
        'requireFirstOrderApproval', 'approvalTimeoutSec', 'roomReceptionPhone', 'hotelUpiVpa', 'timezone',
        'flappyTar', 'flappyDisc', 'spaceTar', 'spaceDisc', 'snakeTar', 'snakeDisc',
        'brickTar', 'brickDisc', 'towerTar', 'towerDisc', 'hockeyTar', 'hockeyDisc',
        'arrowTar', 'arrowDisc', 'ringsTar', 'ringsDisc'
    ];
    v_k text;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Invalid or expired table QR code.',
            'server_time', now()
        );
    END IF;

    SELECT hc.id, hc.hotel_name, hc.menu_data, hc.tax_data, hc.rules_data, hc.floors_data, coalesce(hc.config_version, 1) AS config_version
    INTO v_cfg
    FROM public.hotel_config hc
    WHERE lower(hc.id) = lower(v_ctx.real_hotel_id)
    LIMIT 1;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'CONFIG_NOT_FOUND',
            'message', 'Restaurant configuration unavailable.',
            'server_time', now()
        );
    END IF;

    BEGIN
        v_menu := coalesce(nullif(v_cfg.menu_data::text, '')::jsonb, '[]'::jsonb);
    EXCEPTION WHEN OTHERS THEN
        v_menu := '[]'::jsonb;
    END;

    BEGIN
        v_tax := coalesce(nullif(v_cfg.tax_data::text, '')::jsonb, '{}'::jsonb);
    EXCEPTION WHEN OTHERS THEN
        v_tax := '{}'::jsonb;
    END;

    BEGIN
        v_raw_rules := coalesce(nullif(v_cfg.rules_data::text, '')::jsonb, '{}'::jsonb);
    EXCEPTION WHEN OTHERS THEN
        v_raw_rules := '{}'::jsonb;
    END;

    IF jsonb_typeof(v_raw_rules) = 'object' THEN
        FOREACH v_k IN ARRAY v_rule_keys LOOP
            IF v_raw_rules ? v_k THEN
                v_safe_rules := v_safe_rules || jsonb_build_object(v_k, v_raw_rules -> v_k);
            END IF;
        END LOOP;
    END IF;

    BEGIN
        v_raw_floors := coalesce(nullif(v_cfg.floors_data::text, '')::jsonb, '[]'::jsonb);
    EXCEPTION WHEN OTHERS THEN
        v_raw_floors := '[]'::jsonb;
    END;

    IF jsonb_typeof(v_raw_floors) = 'array' THEN
        FOR v_floor_elem IN SELECT elem FROM jsonb_array_elements(v_raw_floors) AS elem LOOP
            IF jsonb_typeof(v_floor_elem) = 'object' THEN
                v_safe_tables := '[]'::jsonb;
                IF jsonb_typeof(v_floor_elem -> 'tables') = 'array' THEN
                    FOR v_tbl_elem IN SELECT tbl FROM jsonb_array_elements(v_floor_elem -> 'tables') AS tbl LOOP
                        IF jsonb_typeof(v_tbl_elem) = 'object' THEN
                            v_tbl_obj := jsonb_build_object('id', trim(coalesce(v_tbl_elem ->> 'id', '')));
                            IF v_tbl_elem ? 'custom_color' AND nullif(trim(coalesce(v_tbl_elem ->> 'custom_color', '')), '') IS NOT NULL THEN
                                v_tbl_obj := v_tbl_obj || jsonb_build_object('custom_color', trim(v_tbl_elem ->> 'custom_color'));
                            END IF;
                            v_safe_tables := v_safe_tables || jsonb_build_array(v_tbl_obj);
                        END IF;
                    END LOOP;
                END IF;
                v_safe_floors := v_safe_floors || jsonb_build_array(
                    jsonb_build_object(
                        'floorName', trim(coalesce(v_floor_elem ->> 'floorName', '')),
                        'sectionType', upper(trim(coalesce(v_floor_elem ->> 'sectionType', ''))),
                        'tables', v_safe_tables
                    )
                );
            END IF;
        END LOOP;
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'CONFIG_FETCHED',
        'hotel_id', v_ctx.public_hotel_id,
        'hotel_name', coalesce(v_cfg.hotel_name, 'Restaurant'),
        'config_version', v_cfg.config_version,
        'server_time', now(),
        'menu_data', v_menu,
        'tax_data', v_tax,
        'rules_data', v_safe_rules,
        'floors_data', v_safe_floors
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.get_customer_hotel_config(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_customer_hotel_config(text) TO anon, authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 3C. Public RPC: resolve_table_by_qr_token
--     Validates global secret table QR token and returns ONLY opaque IDs + redacted state.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.resolve_table_by_qr_token(text);
DROP FUNCTION IF EXISTS public.resolve_table_by_qr_token(text, text);
DROP FUNCTION IF EXISTS public.resolve_table_by_qr_token(text, text, text);
CREATE OR REPLACE FUNCTION public.resolve_table_by_qr_token(
    p_qr_token text DEFAULT '',
    p_host_secret text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_ctx record;
    v_session public.table_sessions%ROWTYPE;
    v_has_session boolean := false;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.'
        );
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'This QR code is invalid or expired. Please scan the QR code on your table.'
        );
    END IF;

    SELECT ts.*
    INTO v_session
    FROM public.table_sessions ts
    WHERE lower(ts.table_id) = lower(v_ctx.canonical_table_id)
    LIMIT 1;
    v_has_session := FOUND;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'TOKEN_RESOLVED',
        'hotel_id', v_ctx.public_hotel_id,
        'table_id', v_ctx.public_table_id,
        'table_key', v_ctx.table_key,
        'floor_name', v_ctx.floor_name,
        'unit_id', v_ctx.unit_id,
        'session', CASE
            WHEN v_has_session THEN public._safe_customer_session_json(v_session, p_host_secret, v_ctx.public_table_id)
            ELSE NULL
        END
    );
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_table_by_qr_token(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_table_by_qr_token(text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 3D. Owner RPC: get_or_create_table_qr_token (Create or Rotate Secret QR)
--     Authenticated owner/founder only. Rotates token anytime QR leaks.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.get_or_create_table_qr_token(text, text);
DROP FUNCTION IF EXISTS public.get_or_create_table_qr_token(text, text, text, text, boolean);
CREATE OR REPLACE FUNCTION public.get_or_create_table_qr_token(
    p_hotel_id text,
    p_table_id text,
    p_floor_name text DEFAULT '',
    p_unit_id text DEFAULT '',
    p_force_rotate boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_clean_table text := trim(coalesce(p_table_id, ''));
    v_clean_floor text := trim(coalesce(p_floor_name, ''));
    v_clean_unit text := trim(coalesce(p_unit_id, ''));
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_hotel_prefix text;
    v_existing record;
    v_new_token text;
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND (v_caller_email = '' OR v_caller_email <> lower(v_clean_hotel))) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'UNAUTHORIZED',
            'message', 'Only the authenticated restaurant owner can manage table QR tokens.'
        );
    END IF;

    IF v_clean_hotel = '' OR v_clean_table = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Hotel ID and Table ID are required.'
        );
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_table) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TENANT_SCOPE',
            'message', 'Table token ID must belong to your hotel.'
        );
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtext('qr_' || lower(v_clean_hotel) || ':' || lower(replace(substring(v_clean_table FROM length(v_clean_hotel) + 2), '-', '_')))
    );

    SELECT *
    INTO v_existing
    FROM public.table_qr_tokens t
    WHERE lower(t.table_id) = lower(v_clean_table)
      AND lower(t.hotel_id) = lower(v_clean_hotel)
    LIMIT 1
    FOR UPDATE;

    IF FOUND AND NOT coalesce(p_force_rotate, false) THEN
        IF (v_clean_floor <> '' AND v_existing.floor_name IS DISTINCT FROM v_clean_floor)
           OR (v_clean_unit <> '' AND v_existing.unit_id IS DISTINCT FROM v_clean_unit) THEN
            UPDATE public.table_qr_tokens
            SET floor_name = CASE WHEN v_clean_floor <> '' THEN v_clean_floor ELSE floor_name END,
                unit_id = CASE WHEN v_clean_unit <> '' THEN v_clean_unit ELSE unit_id END
            WHERE table_id = v_existing.table_id;
        END IF;

        RETURN jsonb_build_object(
            'success', true,
            'code', 'TOKEN_READY',
            'hotel_id', v_existing.hotel_id,
            'table_id', v_existing.table_id,
            'floor_name', coalesce(NULLIF(v_clean_floor, ''), v_existing.floor_name),
            'unit_id', coalesce(NULLIF(v_clean_unit, ''), v_existing.unit_id),
            'qr_token', v_existing.qr_token,
            'rotated', false,
            'updated_at', v_existing.updated_at
        );
    END IF;

    v_new_token := replace(gen_random_uuid()::text, '-', '')
        || substring(md5(random()::text || clock_timestamp()::text || v_clean_table) FROM 1 FOR 16);

    IF FOUND THEN
        UPDATE public.table_qr_tokens
        SET qr_token = v_new_token,
            floor_name = CASE WHEN v_clean_floor <> '' THEN v_clean_floor ELSE floor_name END,
            unit_id = CASE WHEN v_clean_unit <> '' THEN v_clean_unit ELSE unit_id END,
            updated_at = now()
        WHERE table_id = v_existing.table_id;

        RETURN jsonb_build_object(
            'success', true,
            'code', 'TOKEN_ROTATED',
            'hotel_id', v_existing.hotel_id,
            'table_id', v_existing.table_id,
            'floor_name', coalesce(NULLIF(v_clean_floor, ''), v_existing.floor_name),
            'unit_id', coalesce(NULLIF(v_clean_unit, ''), v_existing.unit_id),
            'qr_token', v_new_token,
            'rotated', true,
            'updated_at', now()
        );
    ELSE
        INSERT INTO public.table_qr_tokens (table_id, hotel_id, floor_name, unit_id, qr_token, updated_at)
        VALUES (v_clean_table, v_clean_hotel, v_clean_floor, v_clean_unit, v_new_token, now());

        RETURN jsonb_build_object(
            'success', true,
            'code', 'TOKEN_CREATED',
            'hotel_id', v_clean_hotel,
            'table_id', v_clean_table,
            'floor_name', v_clean_floor,
            'unit_id', v_clean_unit,
            'qr_token', v_new_token,
            'rotated', coalesce(p_force_rotate, false),
            'updated_at', now()
        );
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.get_or_create_table_qr_token(text, text, text, text, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.get_or_create_table_qr_token(text, text, text, text, boolean) TO authenticated;

-- ----------------------------------------------------------------------------
-- 3E. Customer Invoice Reader RPC: get_customer_table_invoice
--     Resolves hotel/table exclusively via p_qr_token; returns opaque IDs only.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.get_customer_table_invoice(text);
DROP FUNCTION IF EXISTS public.get_customer_table_invoice(text, text);
DROP FUNCTION IF EXISTS public.get_customer_table_invoice(text, text, text);
DROP FUNCTION IF EXISTS public.get_customer_table_invoice(text, text, text, text);
CREATE OR REPLACE FUNCTION public.get_customer_table_invoice(
    p_qr_token text DEFAULT '',
    p_host_secret text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_ctx record;
    v_session public.table_sessions%ROWTYPE;
    v_has_session boolean := false;
    v_table_suffix text;
    v_orders jsonb := '[]'::jsonb;
    v_config_version bigint := 1;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    SELECT coalesce(hc.config_version, 1)
    INTO v_config_version
    FROM public.hotel_config hc
    WHERE lower(hc.id) = lower(v_ctx.real_hotel_id)
    LIMIT 1;
    v_config_version := coalesce(v_config_version, 1);

    v_table_suffix := substring(v_ctx.canonical_table_id FROM length(v_ctx.real_hotel_id) + 2);

    SELECT ts.*
    INTO v_session
    FROM public.table_sessions ts
    WHERE lower(ts.table_id) = lower(v_ctx.canonical_table_id)
    LIMIT 1;
    v_has_session := FOUND;

    SELECT coalesce(
        jsonb_agg(
            jsonb_build_object(
                'id', ao.id,
                'status', ao.status,
                'created_at', ao.created_at,
                'table_id', v_ctx.table_key,
                'hotel_id', v_ctx.public_hotel_id,
                'order_items', coalesce((
                    SELECT jsonb_agg(
                        jsonb_build_object(
                            'id', oi.id,
                            'order_id', oi.order_id,
                            'dish_name', oi.dish_name,
                            'size', oi.size,
                            'qty', oi.qty,
                            'unit_price', oi.unit_price
                        )
                    )
                    FROM public.order_items oi
                    WHERE oi.order_id = ao.id
                ), '[]'::jsonb)
            )
            ORDER BY ao.created_at ASC
        ),
        '[]'::jsonb
    )
    INTO v_orders
    FROM public.active_orders ao
    WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_ctx.real_hotel_id)
      AND ao.status NOT IN ('CANCELLED', 'WAITING_APPROVAL')
      AND lower(replace(
          CASE
              WHEN length(coalesce(ao.table_id, '')) > length(v_ctx.real_hotel_id) + 1
                   AND lower(left(ao.table_id, length(v_ctx.real_hotel_id) + 1)) = lower(v_ctx.real_hotel_id) || '_'
                  THEN substring(ao.table_id FROM length(v_ctx.real_hotel_id) + 2)
              ELSE coalesce(ao.table_id, '')
          END,
          '-', '_'
      )) = lower(replace(v_table_suffix, '-', '_'));

    RETURN jsonb_build_object(
        'success', true,
        'code', 'INVOICE_FETCHED',
        'hotel_id', v_ctx.public_hotel_id,
        'table_id', v_ctx.public_table_id,
        'table_key', v_ctx.table_key,
        'config_version', v_config_version,
        'server_time', now(),
        'session', CASE WHEN v_has_session THEN public._safe_customer_session_json(v_session, p_host_secret, v_ctx.public_table_id) ELSE NULL END,
        'orders', v_orders
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.get_customer_table_invoice(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_customer_table_invoice(text, text) TO anon, authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 3F. Customer Bell RPC: ring_table_waiter_bell
--     Resolves strictly via p_qr_token; returns opaque public table_id.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.ring_table_waiter_bell(text, boolean);
DROP FUNCTION IF EXISTS public.ring_table_waiter_bell(text, text);
DROP FUNCTION IF EXISTS public.ring_table_waiter_bell(text, text, text);
DROP FUNCTION IF EXISTS public.ring_table_waiter_bell(text, text, text, boolean);
CREATE OR REPLACE FUNCTION public.ring_table_waiter_bell(
    p_qr_token text DEFAULT '',
    p_bell_state boolean DEFAULT true
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_ctx record;
    v_table_suffix text := '';
    v_session record;
    v_bell boolean := coalesce(p_bell_state, true);
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.'
        );
    END IF;

    -- Anon callers can only trigger the waiter bell (staff dismisses via authenticated dashboard)
    IF auth.role() = 'anon' THEN
        v_bell := true;
    END IF;

    v_table_suffix := substring(v_ctx.canonical_table_id FROM length(v_ctx.real_hotel_id) + 2);

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_ctx.real_hotel_id) || ':' || lower(replace(v_table_suffix, '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_ctx.canonical_table_id)
    FOR UPDATE
    LIMIT 1;

    IF FOUND THEN
        IF auth.role() = 'anon' AND upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'SESSION_ALREADY_PAID',
                'message', 'Bill is already settled; waiter bell disabled until table reset.'
            );
        END IF;
        IF auth.role() = 'anon'
           AND v_session.last_bell_at IS NOT NULL
           AND (now() - v_session.last_bell_at) < interval '15 seconds' THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'BELL_COOLDOWN',
                'retry_after_sec', greatest(1, ceil(extract(epoch from (interval '15 seconds' - (now() - v_session.last_bell_at))))::integer),
                'message', 'Waiter already alerted! Please wait a few seconds before ringing again.'
            );
        END IF;
        UPDATE public.table_sessions
        SET waiter_bell = v_bell,
            last_bell_at = CASE WHEN v_bell THEN now() ELSE last_bell_at END
        WHERE table_id = v_session.table_id;
    ELSE
        INSERT INTO public.table_sessions (
            table_id, live_bill, discount_claimed, waiter_bell, payment_status, last_bell_at
        )
        VALUES (
            v_ctx.canonical_table_id, '[]'::jsonb, 0, v_bell, 'PENDING', CASE WHEN v_bell THEN now() ELSE NULL END
        );
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'BELL_UPDATED',
        'table_id', v_ctx.public_table_id,
        'waiter_bell', v_bell
    );
END;
$$;

REVOKE ALL ON FUNCTION public.ring_table_waiter_bell(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ring_table_waiter_bell(text, boolean) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 4. Server-Side RPC #1: submit_table_first_order
--    - Resolves hotel & table strictly from p_qr_token (zero client hotel/table/price trust)
--    - Checks blocked_order_devices, order burst limit, menu/stock/price/IST TIMED
--    - Inserts active_orders (status = 'WAITING_APPROVAL') + order_items
--    - Returns ONLY opaque public table_id (never exposes owner email)
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, integer, text);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, text, text);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, text, text, integer);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, text, text, integer, numeric);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, integer, text);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, integer, text, numeric);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, text, text, integer, numeric, integer);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, text, text, integer, numeric, integer, text);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, text, text, integer, numeric, integer, text, text);
CREATE OR REPLACE FUNCTION public.submit_table_first_order(
    p_qr_token text DEFAULT ''::text,
    p_device_id text DEFAULT ''::text,
    p_dish_name text DEFAULT ''::text,
    p_size text DEFAULT 'M'::text,
    p_qty integer DEFAULT 1,
    p_host_secret text DEFAULT ''::text,
    p_expected_unit_price numeric DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_qty integer := p_qty;
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_clean_order_table text := '';
    v_timeout integer := 90;
    v_raw_timeout text := '';
    v_req_approval_flag text := NULL;
    v_bypass_approval boolean := false;
    v_expires_at timestamptz;
    v_block record;
    v_session public.table_sessions%ROWTYPE;
    v_has_session boolean := false;
    v_discount_claimed numeric := 0;
    v_order_id uuid;
    v_price_check jsonb;
    v_resolved_price numeric;
    v_line_total numeric := 0;
    v_cfg_version bigint := 1;
    v_totals jsonb := '{}'::jsonb;
    v_session_suffix text;
    v_pending_secret text;
    v_host_secret text;
    v_bill jsonb := '[]'::jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_found_bill boolean := false;
    v_idx integer;
    v_recent_orders integer := 0;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    IF v_clean_device_id = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Missing required order parameters.',
            'server_time', now()
        );
    END IF;

    IF v_qty IS NULL OR v_qty < 1 OR v_qty > 50 THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_QUANTITY',
            'message', 'Order quantity must be between 1 and 50.',
            'server_time', now()
        );
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    v_clean_hotel_id := v_ctx.real_hotel_id;
    v_clean_session_id := v_ctx.canonical_table_id;
    v_clean_order_table := v_ctx.table_key;
    v_session_suffix := substring(v_clean_session_id FROM length(v_clean_hotel_id) + 2);

    IF public._is_hotel_room_unit(v_clean_hotel_id, v_clean_session_id) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'ROOM_PIN_REQUIRED',
            'message', 'Rooms require 4-digit check-in PIN verification.',
            'server_time', now()
        );
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel_id) || ':' || lower(replace(v_session_suffix, '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT blocked_until, reason
    INTO v_block
    FROM public.blocked_order_devices
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND device_id = v_clean_device_id
      AND blocked_until > now()
    ORDER BY blocked_until DESC
    LIMIT 1;

    IF FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'DEVICE_BLOCKED',
            'blocked_until', v_block.blocked_until,
            'message', 'Ordering from this device is temporarily blocked. Please speak with staff.',
            'server_time', now()
        );
    END IF;

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;
    v_has_session := FOUND;

    IF v_has_session THEN
        v_clean_session_id := v_session.table_id;
        v_discount_claimed := coalesce(v_session.discount_claimed, 0);

        IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'SESSION_ALREADY_PAID',
                'message', 'This bill is already paid. Ask staff to reset the table for new orders.',
                'server_time', now()
            );
        END IF;

        IF coalesce(v_session.is_room_checked_in, false) = true OR v_session.session_mode = 'ROOM_CHECKED_IN' THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'ROOM_PIN_REQUIRED',
                'message', 'Rooms require 4-digit check-in PIN verification.',
                'server_time', now()
            );
        END IF;

        IF v_session.host_device_id IS NOT NULL THEN
            IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
                RETURN jsonb_build_object(
                    'success', false,
                    'code', 'TABLE_ADMIN_LOCKED',
                    'message', 'Ordering is paused for this table. Please ask staff.',
                    'server_time', now()
                );
            ELSIF v_session.host_claim_secret IS NOT NULL
              AND v_clean_host_secret <> ''
              AND v_clean_host_secret = v_session.host_claim_secret THEN
                RETURN jsonb_build_object(
                    'success', false,
                    'code', 'ALREADY_HOST',
                    'message', 'You are already the Verified Table Host.',
                    'server_time', now()
                );
            ELSE
                RETURN jsonb_build_object(
                    'success', false,
                    'code', 'HOST_ALREADY_ACTIVE',
                    'message', 'Host Active — ask table host to order',
                    'server_time', now()
                );
            END IF;
        END IF;

        IF v_session.session_mode = 'WAITING_APPROVAL'
           AND v_session.pending_expires_at IS NOT NULL
           AND v_session.pending_expires_at > now() THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'ALREADY_WAITING_APPROVAL',
                'is_caller_pending', (
                    v_session.pending_claim_secret IS NOT NULL
                    AND v_clean_host_secret <> ''
                    AND v_clean_host_secret = v_session.pending_claim_secret
                ),
                'pending_expires_at', v_session.pending_expires_at,
                'message', 'Someone at your table just sent the first order — waiting for approval',
                'server_time', now()
            );
        END IF;

        IF coalesce(v_session.session_mode, 'IDLE') = 'PRE_APPROVED' THEN
            v_bypass_approval := true;
        END IF;
    END IF;

    SELECT count(*)
    INTO v_recent_orders
    FROM public.active_orders ao
    WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_clean_hotel_id)
      AND ao.status <> 'CANCELLED'
      AND ao.created_at > now() - interval '60 seconds'
      AND lower(replace(
          CASE
              WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel_id) + 1
                   AND lower(left(ao.table_id, length(v_clean_hotel_id) + 1)) = lower(v_clean_hotel_id) || '_'
                  THEN substring(ao.table_id FROM length(v_clean_hotel_id) + 2)
              ELSE coalesce(ao.table_id, '')
          END,
          '-', '_'
      )) = lower(replace(v_session_suffix, '-', '_'));

    IF v_recent_orders >= 5 THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'ORDER_RATE_LIMITED',
            'message', 'Too many orders placed in a short time. Please wait a minute before ordering again.',
            'server_time', now()
        );
    END IF;

    v_price_check := public._resolve_validated_menu_item_price(
        v_clean_hotel_id,
        v_clean_dish,
        v_clean_size,
        true,
        p_expected_unit_price
    );
    v_cfg_version := coalesce((v_price_check ->> 'config_version')::bigint, 1);

    IF NOT coalesce((v_price_check ->> 'ok')::boolean, false) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', coalesce(v_price_check ->> 'code', 'INVALID_DISH'),
            'message', coalesce(v_price_check ->> 'message', 'Dish cannot be ordered right now.'),
            'item_name', coalesce(v_price_check ->> 'item_name', v_clean_dish),
            'config_version', v_cfg_version,
            'server_time', now()
        );
    END IF;

    v_clean_dish := v_price_check ->> 'dish_name';
    v_resolved_price := (v_price_check ->> 'unit_price')::numeric;
    v_line_total := round(v_resolved_price * v_qty, 2);

    BEGIN
        SELECT trim(coalesce(NULLIF(hc.rules_data::text, '')::jsonb ->> 'approvalTimeoutSec', '')),
               NULLIF(hc.rules_data::text, '')::jsonb ->> 'requireFirstOrderApproval'
        INTO v_raw_timeout, v_req_approval_flag
        FROM public.hotel_config hc
        WHERE lower(hc.id) = lower(v_clean_hotel_id)
        LIMIT 1;
    EXCEPTION WHEN OTHERS THEN
        v_raw_timeout := '';
        v_req_approval_flag := NULL;
    END;

    IF lower(trim(coalesce(v_req_approval_flag, 'true'))) = 'false' THEN
        v_bypass_approval := true;
    END IF;

    UPDATE public.active_orders
    SET status = 'CANCELLED'
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND status = 'WAITING_APPROVAL'
      AND (
          lower(table_id) = lower(v_clean_order_table)
          OR lower(table_id) = lower(v_clean_session_id)
      );

    IF v_bypass_approval THEN
        INSERT INTO public.active_orders (hotel_id, table_id, status)
        VALUES (v_clean_hotel_id, v_clean_order_table, 'PENDING')
        RETURNING id INTO v_order_id;

        INSERT INTO public.order_items (order_id, dish_name, size, qty, unit_price)
        VALUES (v_order_id, v_clean_dish, v_clean_size, v_qty, v_resolved_price);

        v_bill := CASE
            WHEN v_has_session AND jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb
            ELSE '[]'::jsonb
        END;

        FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1
        LOOP
            v_elem := v_bill -> v_idx;
            IF NOT v_found_bill
               AND lower(trim(coalesce(v_elem ->> 'name', ''))) = lower(v_clean_dish)
               AND upper(coalesce(v_elem ->> 'size', 'M')) = v_clean_size THEN
                v_elem := jsonb_set(v_elem, '{price}', to_jsonb(v_resolved_price));
                v_elem := jsonb_set(
                    v_elem,
                    '{qty}',
                    to_jsonb(
                        CASE
                            WHEN trim(coalesce(v_elem ->> 'qty', '')) ~ '^\d+$'
                                THEN (v_elem ->> 'qty')::integer
                            ELSE 0
                        END + v_qty
                    )
                );
                v_found_bill := true;
            END IF;
            v_new_bill := v_new_bill || jsonb_build_array(v_elem);
        END LOOP;

        IF NOT v_found_bill THEN
            v_new_bill := v_new_bill || jsonb_build_array(
                jsonb_build_object('name', v_clean_dish, 'size', v_clean_size, 'price', v_resolved_price, 'qty', v_qty)
            );
        END IF;

        v_host_secret := replace(pg_catalog.gen_random_uuid()::text, '-', '')
            || substring(md5(random()::text || clock_timestamp()::text || v_clean_device_id), 1, 16);

        IF v_has_session THEN
            UPDATE public.table_sessions
            SET live_bill = v_new_bill,
                host_device_id = v_clean_device_id,
                host_claim_secret = v_host_secret,
                session_mode = 'HOST_LOCKED',
                host_verified_at = now(),
                pending_device_id = NULL,
                pending_claim_secret = NULL,
                pending_expires_at = NULL
            WHERE table_id = v_clean_session_id;
        ELSE
            INSERT INTO public.table_sessions (
                table_id, live_bill, discount_claimed, waiter_bell, payment_status,
                host_device_id, host_claim_secret, session_mode, host_verified_at
            )
            VALUES (
                v_clean_session_id, v_new_bill, 0, false, 'PENDING',
                v_clean_device_id, v_host_secret, 'HOST_LOCKED', now()
            );
        END IF;

        v_totals := public._calculate_server_bill_totals(
            v_clean_hotel_id,
            v_new_bill,
            v_discount_claimed
        );

        RETURN jsonb_build_object(
            'success', true,
            'code', 'ORDERED_PRE_APPROVED',
            'order_id', v_order_id,
            'table_id', v_ctx.public_table_id,
            'unit_price', v_resolved_price,
            'line_total', v_line_total,
            'totals', v_totals,
            'config_version', v_cfg_version,
            'server_time', now(),
            'host_secret', v_host_secret,
            'live_bill', v_new_bill
        );
    END IF;

    v_totals := public._calculate_server_bill_totals(
        v_clean_hotel_id,
        jsonb_build_array(
            jsonb_build_object('name', v_clean_dish, 'size', v_clean_size, 'price', v_resolved_price, 'qty', v_qty)
        ),
        v_discount_claimed
    );

    v_timeout := CASE
        WHEN v_raw_timeout ~ '^\d+$' THEN greatest(30, least(180, v_raw_timeout::integer))
        ELSE 90
    END;
    v_expires_at := now() + make_interval(secs => v_timeout);

    INSERT INTO public.active_orders (hotel_id, table_id, status)
    VALUES (v_clean_hotel_id, v_clean_order_table, 'WAITING_APPROVAL')
    RETURNING id INTO v_order_id;

    INSERT INTO public.order_items (order_id, dish_name, size, qty, unit_price)
    VALUES (v_order_id, v_clean_dish, v_clean_size, v_qty, v_resolved_price);

    v_pending_secret := replace(pg_catalog.gen_random_uuid()::text, '-', '')
        || substring(md5(random()::text || clock_timestamp()::text || v_clean_device_id), 1, 16);

    INSERT INTO public.table_sessions (
        table_id,
        live_bill,
        discount_claimed,
        waiter_bell,
        payment_status,
        session_mode,
        pending_device_id,
        pending_claim_secret,
        pending_expires_at
    )
    VALUES (
        v_clean_session_id,
        '[]'::jsonb,
        0,
        false,
        'PENDING',
        'WAITING_APPROVAL',
        v_clean_device_id,
        v_pending_secret,
        v_expires_at
    )
    ON CONFLICT (table_id) DO UPDATE
    SET session_mode = 'WAITING_APPROVAL',
        pending_device_id = EXCLUDED.pending_device_id,
        pending_claim_secret = EXCLUDED.pending_claim_secret,
        pending_expires_at = EXCLUDED.pending_expires_at;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'WAITING_APPROVAL',
        'order_id', v_order_id,
        'table_id', v_ctx.public_table_id,
        'unit_price', v_resolved_price,
        'line_total', v_line_total,
        'totals', v_totals,
        'config_version', v_cfg_version,
        'server_time', now(),
        'pending_secret', v_pending_secret,
        'pending_expires_at', v_expires_at
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.submit_table_first_order(text, text, text, text, integer, text, numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.submit_table_first_order(text, text, text, text, integer, text, numeric) TO anon, authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 5. Server-Side RPC #2: verify_room_pin_and_claim_host
--    - Resolves room & hotel strictly via p_qr_token (zero email leak)
--    - Validates entered 4-digit PIN against private room_access_pins
--    - Locks out with escalating cooldown after 5/10/15 incorrect tries
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.verify_room_pin_and_claim_host(text, text, text);
DROP FUNCTION IF EXISTS public.verify_room_pin_and_claim_host(text, text, text, text);
DROP FUNCTION IF EXISTS public.verify_room_pin_and_claim_host(text, text, text, text, text);
CREATE OR REPLACE FUNCTION public.verify_room_pin_and_claim_host(
    p_qr_token text DEFAULT '',
    p_entered_pin text DEFAULT '',
    p_device_id text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_qr_token text := trim(coalesce(p_qr_token, ''));
    v_pin_input text := trim(coalesce(p_entered_pin, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_ctx record;
    v_session record;
    v_pin_row record;
    v_block record;
    v_next_attempts integer;
    v_lock_until timestamptz;
    v_host_secret text;
BEGIN
    IF v_clean_qr_token = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code in your room.'
        );
    END IF;

    IF v_clean_device_id = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Missing device identifier.'
        );
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_qr_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code in your room.'
        );
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_ctx.real_hotel_id) || ':' || lower(replace(substring(v_ctx.canonical_table_id FROM length(v_ctx.real_hotel_id) + 2), '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_ctx.canonical_table_id)
    FOR UPDATE;

    IF NOT FOUND OR coalesce(v_session.is_room_checked_in, false) = false THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'ROOM_NOT_CHECKED_IN',
            'message', 'Room Check-In Pending. Please contact Reception.'
        );
    END IF;

    IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'TABLE_ADMIN_LOCKED',
            'message', 'Room ordering is temporarily paused by Reception.'
        );
    END IF;

    IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'SESSION_ALREADY_PAID',
            'message', 'This room bill is already settled. Please ask Reception to reset the room.'
        );
    END IF;

    SELECT *
    INTO v_pin_row
    FROM public.room_access_pins
    WHERE lower(table_id) = lower(v_session.table_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'ROOM_NOT_CHECKED_IN',
            'message', 'Room verification PIN is not configured yet. Please contact Reception.'
        );
    END IF;

    -- Check device blocklist for this hotel
    SELECT blocked_until
    INTO v_block
    FROM public.blocked_order_devices
    WHERE lower(hotel_id) = lower(v_pin_row.hotel_id)
      AND device_id = v_clean_device_id
      AND blocked_until > now()
    LIMIT 1;

    IF FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'DEVICE_BLOCKED',
            'message', 'Ordering from this device is blocked. Please contact Reception.'
        );
    END IF;

    -- Check active PIN lockout
    IF v_pin_row.locked_until IS NOT NULL AND v_pin_row.locked_until > now() THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'PIN_LOCKED',
            'locked_until', v_pin_row.locked_until,
            'message', format('Too many wrong attempts, try in %s mins', greatest(1, ceil(extract(epoch from (v_pin_row.locked_until - now())) / 60.0)::integer))
        );
    END IF;

    -- Verify 4-digit PIN (escalating lockout: 5+ => 5m, 10+ => 15m, 15+ => 60m)
    IF v_pin_input !~ '^\d{4}$' OR v_pin_input <> trim(v_pin_row.pin_last4) THEN
        v_next_attempts := coalesce(v_pin_row.failed_attempts, 0) + 1;

        IF v_next_attempts >= 5 THEN
            v_lock_until := now() + make_interval(mins => (
                CASE
                    WHEN v_next_attempts >= 15 THEN 60
                    WHEN v_next_attempts >= 10 THEN 15
                    ELSE 5
                END
            ));
            UPDATE public.room_access_pins
            SET failed_attempts = v_next_attempts,
                locked_until = v_lock_until,
                updated_at = now()
            WHERE table_id = v_pin_row.table_id;

            RETURN jsonb_build_object(
                'success', false,
                'code', 'PIN_LOCKED',
                'attempts', v_next_attempts,
                'remaining_attempts', 0,
                'locked_until', v_lock_until,
                'message', format('Too many wrong attempts, try in %s mins', CASE WHEN v_next_attempts >= 15 THEN 60 WHEN v_next_attempts >= 10 THEN 15 ELSE 5 END)
            );
        ELSE
            UPDATE public.room_access_pins
            SET failed_attempts = v_next_attempts,
                locked_until = NULL,
                updated_at = now()
            WHERE table_id = v_pin_row.table_id;

            RETURN jsonb_build_object(
                'success', false,
                'code', 'INVALID_PIN',
                'attempts', v_next_attempts,
                'remaining_attempts', 5 - v_next_attempts,
                'message', format('Incorrect 4-digit PIN. %s attempt(s) remaining.', 5 - v_next_attempts)
            );
        END IF;
    END IF;

    -- PIN matched: reset failed attempts & lock host_claim_secret on table_sessions
    UPDATE public.room_access_pins
    SET failed_attempts = 0,
        locked_until = NULL,
        updated_at = now()
    WHERE table_id = v_pin_row.table_id;

    v_host_secret := replace(gen_random_uuid()::text, '-', '')
        || substring(md5(random()::text || clock_timestamp()::text || v_clean_device_id), 1, 16);

    UPDATE public.table_sessions
    SET host_device_id = v_clean_device_id,
        host_claim_secret = v_host_secret,
        pending_device_id = NULL,
        pending_claim_secret = NULL,
        pending_expires_at = NULL,
        session_mode = 'HOST_LOCKED',
        host_verified_at = now()
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'ROOM_UNLOCKED',
        'table_id', v_ctx.public_table_id,
        'host_secret', v_host_secret,
        'guest_name', v_pin_row.guest_name
    );
END;
$$;

REVOKE ALL ON FUNCTION public.verify_room_pin_and_claim_host(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.verify_room_pin_and_claim_host(text, text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 6. Server-Side RPC #3: approve_pending_first_order
--    - Authenticated hotel owner only
--    - Verifies order is still WAITING_APPROVAL and not expired
--    - Updates active_orders.status -> 'PENDING' (fires KDS + siren)
--    - Appends items to table_sessions.live_bill
--    - Locks host_device_id = pending_device_id and session_mode = 'HOST_LOCKED'
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.approve_pending_first_order(uuid, text);
CREATE OR REPLACE FUNCTION public.approve_pending_first_order(
    p_order_id uuid,
    p_table_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_table_id text := trim(coalesce(p_table_id, ''));
    v_clean_suffix text := '';
    v_order_suffix text := '';
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_hotel_lower text := '';
    v_caller_prefix text;
    v_order record;
    v_session record;
    v_item record;
    v_bill jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_found_in_bill boolean;
    v_price_check jsonb;
    v_unit_price numeric;
    v_idx integer;
    v_host_id text;
    v_host_secret text;
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND v_caller_email = '') THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'UNAUTHORIZED',
            'message', 'Only an authenticated hotel admin can approve orders.'
        );
    END IF;

    IF p_order_id IS NULL OR v_clean_table_id = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Order ID and Table ID are required.'
        );
    END IF;

    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_order
    FROM public.active_orders
    WHERE id = p_order_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_FOUND',
            'message', 'Pending order not found.'
        );
    END IF;

    v_hotel_lower := lower(trim(coalesce(v_order.hotel_id, '')));
    IF NOT v_is_founder AND v_hotel_lower <> v_caller_email THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'FORBIDDEN',
            'message', 'You do not have permission to approve this order.'
        );
    END IF;

    v_caller_prefix := replace(replace(replace(v_hotel_lower, '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF length(v_clean_table_id) <= length(v_hotel_lower) + 1
       OR lower(left(v_clean_table_id, length(v_hotel_lower) + 1)) <> v_hotel_lower || '_'
       OR lower(v_clean_table_id) NOT LIKE v_caller_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TENANT_SCOPE',
            'message', 'Table session does not belong to your restaurant.'
        );
    END IF;

    v_clean_suffix := substring(v_clean_table_id FROM length(v_hotel_lower) + 2);
    IF length(coalesce(v_order.table_id, '')) > length(v_hotel_lower) + 1
       AND lower(left(v_order.table_id, length(v_hotel_lower) + 1)) = v_hotel_lower || '_' THEN
        v_order_suffix := substring(v_order.table_id FROM length(v_hotel_lower) + 2);
    ELSE
        v_order_suffix := trim(coalesce(v_order.table_id, ''));
    END IF;

    IF lower(replace(v_clean_suffix, '-', '_')) <> lower(replace(v_order_suffix, '-', '_')) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_SCOPE',
            'message', 'Order does not match the requested table session.'
        );
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtext(v_hotel_lower || ':' || lower(replace(v_clean_suffix, '-', '_')))
    );

    IF v_order.status <> 'WAITING_APPROVAL' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_WAITING',
            'message', 'Order is no longer waiting for approval.'
        );
    END IF;

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE length(table_id) > length(v_hotel_lower) + 1
      AND lower(left(table_id, length(v_hotel_lower) + 1)) = v_hotel_lower || '_'
      AND (
          lower(table_id) = lower(v_clean_table_id)
          OR lower(replace(substring(table_id FROM length(v_hotel_lower) + 2), '-', '_'))
             = lower(replace(v_clean_suffix, '-', '_'))
      )
    ORDER BY (lower(table_id) = lower(v_clean_table_id)) DESC
    FOR UPDATE
    LIMIT 1;

    IF NOT FOUND OR v_session.session_mode <> 'WAITING_APPROVAL' THEN
        UPDATE public.active_orders SET status = 'CANCELLED' WHERE id = p_order_id;
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_WAITING',
            'message', 'Table session is no longer waiting for approval.'
        );
    END IF;

    IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
        UPDATE public.active_orders SET status = 'CANCELLED' WHERE id = p_order_id;
        RETURN jsonb_build_object(
            'success', false,
            'code', 'SESSION_ALREADY_PAID',
            'message', 'Table bill is already settled.'
        );
    END IF;

    IF v_session.pending_expires_at IS NULL OR v_session.pending_expires_at <= now() THEN
        UPDATE public.active_orders
        SET status = 'CANCELLED'
        WHERE id = p_order_id;

        UPDATE public.table_sessions
        SET session_mode = 'IDLE',
            pending_device_id = NULL,
            pending_claim_secret = NULL,
            pending_expires_at = NULL
        WHERE table_id = v_session.table_id;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'EXPIRED',
            'message', '⚠️ Request already expired.'
        );
    END IF;

    -- 1. Validate & price every pending item strictly from hotel_config.menu_data BEFORE approving
    v_bill := CASE
        WHEN jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb
        ELSE '[]'::jsonb
    END;

    FOR v_item IN
        SELECT id, dish_name, size, qty
        FROM public.order_items
        WHERE order_id = p_order_id
    LOOP
        v_price_check := public._resolve_validated_menu_item_price(v_order.hotel_id, v_item.dish_name, v_item.size, true);
        IF NOT coalesce((v_price_check ->> 'ok')::boolean, false) THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', coalesce(v_price_check ->> 'code', 'INVALID_DISH'),
                'message', coalesce(v_price_check ->> 'message', 'Pending order contains unavailable/invalid menu item.')
            );
        END IF;

        v_unit_price := (v_price_check ->> 'unit_price')::numeric;

        UPDATE public.order_items
        SET unit_price = v_unit_price
        WHERE id = v_item.id;

        v_found_in_bill := false;
        v_new_bill := '[]'::jsonb;

        FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1
        LOOP
            v_elem := v_bill -> v_idx;
            IF NOT v_found_in_bill
               AND lower(trim(coalesce(v_elem ->> 'name', ''))) = lower(trim(coalesce(v_price_check ->> 'dish_name', v_item.dish_name, '')))
               AND upper(coalesce(v_elem ->> 'size', 'M')) = upper(coalesce(v_item.size, 'M')) THEN
                v_elem := jsonb_set(
                    v_elem,
                    '{qty}',
                    to_jsonb(coalesce((v_elem ->> 'qty')::integer, 0) + coalesce(v_item.qty, 1))
                );
                v_found_in_bill := true;
            END IF;
            v_new_bill := v_new_bill || jsonb_build_array(v_elem);
        END LOOP;

        IF NOT v_found_in_bill THEN
            v_new_bill := v_new_bill || jsonb_build_array(
                jsonb_build_object(
                    'name', coalesce(v_price_check ->> 'dish_name', v_item.dish_name),
                    'size', upper(coalesce(v_item.size, 'M')),
                    'price', v_unit_price,
                    'qty', coalesce(v_item.qty, 1)
                )
            );
        END IF;

        v_bill := v_new_bill;
    END LOOP;

    -- 2. Promote active_orders -> PENDING (fires KDS Realtime + Siren)
    UPDATE public.active_orders
    SET status = 'PENDING'
    WHERE id = p_order_id;

    v_host_id := coalesce(v_session.pending_device_id, v_session.host_device_id);
    v_host_secret := coalesce(
        NULLIF(trim(coalesce(v_session.pending_claim_secret, '')), ''),
        replace(pg_catalog.gen_random_uuid()::text, '-', '') || substring(md5(random()::text || clock_timestamp()::text || coalesce(v_host_id, '')), 1, 16)
    );

    -- 3. Lock host_device_id & promote pending secret -> host_claim_secret
    UPDATE public.table_sessions
    SET live_bill = v_bill,
        host_device_id = v_host_id,
        host_claim_secret = v_host_secret,
        session_mode = 'HOST_LOCKED',
        host_verified_at = now(),
        pending_device_id = NULL,
        pending_claim_secret = NULL,
        pending_expires_at = NULL
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'APPROVED',
        'order_id', p_order_id,
        'table_id', v_session.table_id,
        'live_bill', v_bill
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.approve_pending_first_order(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.approve_pending_first_order(uuid, text) TO authenticated, postgres, service_role;

-- Admin Manual Table Pre-Start / Idle Toggle RPC (Dining Tables Only)
DROP FUNCTION IF EXISTS public.admin_start_table_session(text, text, text);

CREATE OR REPLACE FUNCTION public.admin_start_table_session(
    p_hotel_id text,
    p_table_id text,
    p_action text DEFAULT 'START'::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_clean_table text := trim(coalesce(p_table_id, ''));
    v_clean_action text := upper(coalesce(nullif(trim(p_action), ''), 'START'));
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_hotel_prefix text;
    v_suffix text := '';
    v_session public.table_sessions%ROWTYPE;
    v_has_session boolean := false;
    v_has_waiting_order boolean := false;
    v_has_active_kds boolean := false;
    v_bill jsonb := '[]'::jsonb;
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND (v_caller_email = '' OR v_caller_email <> lower(v_clean_hotel))) THEN
        RETURN jsonb_build_object('success', false, 'code', 'UNAUTHORIZED', 'message', 'Only the authenticated owner can manage tables.');
    END IF;

    IF v_clean_hotel = '' OR v_clean_table = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Hotel ID and Table ID are required.');
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF length(v_clean_table) <= length(v_clean_hotel) + 1
       OR lower(left(v_clean_table, length(v_clean_hotel) + 1)) <> lower(v_clean_hotel) || '_'
       OR lower(v_clean_table) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Table does not belong to your hotel.');
    END IF;

    IF public._is_hotel_room_unit(v_clean_hotel, v_clean_table) THEN
        RETURN jsonb_build_object('success', false, 'code', 'ROOM_PIN_REQUIRED', 'message', 'Rooms must be checked in using the 4-Digit Room PIN modal.');
    END IF;

    v_suffix := substring(v_clean_table FROM length(v_clean_hotel) + 2);

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel) || ':' || lower(replace(v_suffix, '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT ts.*
    INTO v_session
    FROM public.table_sessions ts
    WHERE length(ts.table_id) > length(v_clean_hotel) + 1
      AND lower(left(ts.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
      AND (
          lower(ts.table_id) = lower(v_clean_table)
          OR lower(replace(substring(ts.table_id FROM length(v_clean_hotel) + 2), '-', '_'))
             = lower(replace(v_suffix, '-', '_'))
      )
    ORDER BY (lower(ts.table_id) = lower(v_clean_table)) DESC
    FOR UPDATE
    LIMIT 1;
    v_has_session := FOUND;

    IF v_clean_action = 'RESET_TO_IDLE' THEN
        IF NOT v_has_session THEN
            RETURN jsonb_build_object('success', true, 'code', 'ALREADY_IDLE', 'table_id', v_clean_table);
        END IF;

        IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
            RETURN jsonb_build_object('success', false, 'code', 'SESSION_ALREADY_PAID', 'message', 'Paid bill must be settled using Clear & Settle Table.');
        END IF;

        v_bill := CASE WHEN jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb ELSE '[]'::jsonb END;
        SELECT EXISTS (
            SELECT 1
            FROM public.active_orders ao
            WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_clean_hotel)
              AND ao.status NOT IN ('COMPLETED', 'CANCELLED', 'WAITING_APPROVAL')
              AND lower(replace(
                  CASE
                      WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel) + 1
                           AND lower(left(ao.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
                          THEN substring(ao.table_id FROM length(v_clean_hotel) + 2)
                      ELSE coalesce(ao.table_id, '')
                  END,
                  '-', '_'
              )) = lower(replace(v_suffix, '-', '_'))
        ) INTO v_has_active_kds;

        IF coalesce(v_session.session_mode, 'IDLE') = 'PRE_APPROVED'
           AND (v_session.host_device_id IS NULL OR v_session.host_device_id = '')
           AND jsonb_array_length(v_bill) = 0
           AND NOT v_has_active_kds THEN
            UPDATE public.table_sessions
            SET session_mode = 'IDLE',
                pending_device_id = NULL,
                pending_claim_secret = NULL,
                pending_expires_at = NULL
            WHERE table_id = v_session.table_id;

            RETURN jsonb_build_object('success', true, 'code', 'RESET_TO_IDLE', 'table_id', v_session.table_id);
        END IF;

        RETURN jsonb_build_object('success', true, 'code', 'SESSION_PRESERVED', 'session_mode', v_session.session_mode, 'table_id', v_session.table_id);
    END IF;

    IF v_has_session THEN
        IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
            RETURN jsonb_build_object('success', false, 'code', 'SESSION_ALREADY_PAID', 'message', 'Bill is marked Paid. Use Clear & Settle Table before restarting.');
        END IF;

        SELECT EXISTS (
            SELECT 1
            FROM public.active_orders ao
            WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_clean_hotel)
              AND ao.status = 'WAITING_APPROVAL'
              AND lower(replace(
                  CASE
                      WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel) + 1
                           AND lower(left(ao.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
                          THEN substring(ao.table_id FROM length(v_clean_hotel) + 2)
                      ELSE coalesce(ao.table_id, '')
                  END,
                  '-', '_'
              )) = lower(replace(v_suffix, '-', '_'))
        ) INTO v_has_waiting_order;

        IF v_session.session_mode = 'WAITING_APPROVAL'
           AND v_session.pending_expires_at IS NOT NULL
           AND v_session.pending_expires_at > now()
           AND v_has_waiting_order THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'PENDING_ORDER_EXISTS',
                'message', 'Customer 1st order is awaiting approval on this table. Click Approve on the pending order card.'
            );
        END IF;

        IF v_session.host_device_id IS NOT NULL AND v_session.host_device_id <> 'ADMIN_LOCKED' THEN
            RETURN jsonb_build_object(
                'success', true,
                'code', 'ALREADY_ACTIVE',
                'table_id', v_session.table_id,
                'session_mode', v_session.session_mode
            );
        END IF;

        UPDATE public.active_orders ao
        SET status = 'CANCELLED'
        WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_clean_hotel)
          AND ao.status = 'WAITING_APPROVAL'
          AND lower(replace(
              CASE
                  WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel) + 1
                       AND lower(left(ao.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
                      THEN substring(ao.table_id FROM length(v_clean_hotel) + 2)
                  ELSE coalesce(ao.table_id, '')
              END,
              '-', '_'
          )) = lower(replace(v_suffix, '-', '_'));

        UPDATE public.table_sessions
        SET session_mode = 'PRE_APPROVED',
            host_device_id = NULL,
            host_claim_secret = NULL,
            host_verified_at = NULL,
            pending_device_id = NULL,
            pending_claim_secret = NULL,
            pending_expires_at = NULL,
            is_room_checked_in = false
        WHERE table_id = v_session.table_id;

        RETURN jsonb_build_object(
            'success', true,
            'code', 'TABLE_PRE_APPROVED',
            'table_id', v_session.table_id,
            'session_mode', 'PRE_APPROVED'
        );
    END IF;

    INSERT INTO public.table_sessions (
        table_id, live_bill, discount_claimed, waiter_bell, payment_status,
        session_mode, is_room_checked_in
    )
    VALUES (
        v_clean_table, '[]'::jsonb, 0, false, 'PENDING',
        'PRE_APPROVED', false
    );

    RETURN jsonb_build_object(
        'success', true,
        'code', 'TABLE_PRE_APPROVED',
        'table_id', v_clean_table,
        'session_mode', 'PRE_APPROVED'
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.admin_start_table_session(text, text, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_start_table_session(text, text, text) TO authenticated, postgres, service_role;

-- Transactional Admin Reject Pending 1st Order RPC
DROP FUNCTION IF EXISTS public.admin_reject_pending_first_order(uuid, text, text, boolean);

CREATE OR REPLACE FUNCTION public.admin_reject_pending_first_order(
    p_order_id uuid,
    p_table_id text,
    p_device_id text DEFAULT ''::text,
    p_should_block boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_table_id text := trim(coalesce(p_table_id, ''));
    v_clean_device text := trim(coalesce(p_device_id, ''));
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_order record;
    v_hotel_lower text := '';
    v_clean_suffix text := '';
    v_order_suffix text := '';
    v_session record;
    v_block_dev text := '';
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND v_caller_email = '') THEN
        RETURN jsonb_build_object('success', false, 'code', 'UNAUTHORIZED', 'message', 'Admin login required.');
    END IF;

    IF p_order_id IS NULL OR v_clean_table_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Order ID and Table ID are required.');
    END IF;

    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_order
    FROM public.active_orders
    WHERE id = p_order_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'code', 'NOT_FOUND', 'message', 'Pending order not found.');
    END IF;

    v_hotel_lower := lower(trim(coalesce(v_order.hotel_id, '')));
    IF NOT v_is_founder AND v_hotel_lower <> v_caller_email THEN
        RETURN jsonb_build_object('success', false, 'code', 'FORBIDDEN', 'message', 'Cross-tenant access denied.');
    END IF;

    IF length(v_clean_table_id) <= length(v_hotel_lower) + 1
       OR lower(left(v_clean_table_id, length(v_hotel_lower) + 1)) <> v_hotel_lower || '_' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Table session does not belong to this hotel.');
    END IF;

    v_clean_suffix := substring(v_clean_table_id FROM length(v_hotel_lower) + 2);
    IF length(coalesce(v_order.table_id, '')) > length(v_hotel_lower) + 1
       AND lower(left(v_order.table_id, length(v_hotel_lower) + 1)) = v_hotel_lower || '_' THEN
        v_order_suffix := substring(v_order.table_id FROM length(v_hotel_lower) + 2);
    ELSE
        v_order_suffix := trim(coalesce(v_order.table_id, ''));
    END IF;

    IF lower(replace(v_clean_suffix, '-', '_')) <> lower(replace(v_order_suffix, '-', '_')) THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_SCOPE', 'message', 'Order does not match table session.');
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtext(v_hotel_lower || ':' || lower(replace(v_clean_suffix, '-', '_')))
    );

    UPDATE public.active_orders
    SET status = 'CANCELLED'
    WHERE id = p_order_id;

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE length(table_id) > length(v_hotel_lower) + 1
      AND lower(left(table_id, length(v_hotel_lower) + 1)) = v_hotel_lower || '_'
      AND (
          lower(table_id) = lower(v_clean_table_id)
          OR lower(replace(substring(table_id FROM length(v_hotel_lower) + 2), '-', '_'))
             = lower(replace(v_clean_suffix, '-', '_'))
      )
    ORDER BY (lower(table_id) = lower(v_clean_table_id)) DESC
    FOR UPDATE
    LIMIT 1;

    IF FOUND THEN
        v_block_dev := coalesce(nullif(v_clean_device, ''), v_session.pending_device_id, '');
        IF v_session.session_mode = 'WAITING_APPROVAL' THEN
            UPDATE public.table_sessions
            SET session_mode = 'IDLE',
                pending_device_id = NULL,
                pending_claim_secret = NULL,
                pending_expires_at = NULL
            WHERE table_id = v_session.table_id;
        END IF;
    ELSE
        v_block_dev := v_clean_device;
    END IF;

    IF coalesce(p_should_block, false) AND v_block_dev <> '' THEN
        INSERT INTO public.blocked_order_devices (hotel_id, device_id, blocked_until, reason)
        VALUES (v_order.hotel_id, v_block_dev, now() + interval '24 hours', 'Rejected fake first order by Admin')
        ON CONFLICT (hotel_id, device_id) DO UPDATE
        SET blocked_until = EXCLUDED.blocked_until,
            reason = EXCLUDED.reason;
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', CASE WHEN coalesce(p_should_block, false) THEN 'REJECTED_AND_BLOCKED' ELSE 'REJECTED' END,
        'order_id', p_order_id,
        'table_id', coalesce(v_session.table_id, v_clean_table_id)
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.admin_reject_pending_first_order(uuid, text, text, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_reject_pending_first_order(uuid, text, text, boolean) TO authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 7. Companion Helper RPC: claim_table_host_direct
--    Used when Admin sets requireFirstOrderApproval = false (rush-hour fast mode).
--    Checks blocklist and atomically claims host_device_id on first order.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.claim_table_host_direct(text, text, text);
DROP FUNCTION IF EXISTS public.claim_table_host_direct(text, text, text, text);
DROP FUNCTION IF EXISTS public.claim_table_host_direct(text, text, text, text, text);
CREATE OR REPLACE FUNCTION public.claim_table_host_direct(
    p_qr_token text DEFAULT ''::text,
    p_device_id text DEFAULT ''::text,
    p_host_secret text DEFAULT ''::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_block record;
    v_session record;
    v_has_session boolean := false;
    v_req_approval_flag text := NULL;
    v_host_secret text := '';
    v_is_pre_approved boolean := false;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    IF v_clean_device_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing device identifier.');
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

    IF public._is_hotel_room_unit(v_clean_hotel_id, v_clean_session_id) THEN
        RETURN jsonb_build_object('success', false, 'code', 'ROOM_PIN_REQUIRED', 'message', 'Rooms require 4-digit check-in PIN verification.');
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel_id) || ':' || lower(replace(substring(v_clean_session_id FROM length(v_clean_hotel_id) + 2), '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT blocked_until
    INTO v_block
    FROM public.blocked_order_devices
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND device_id = v_clean_device_id
      AND blocked_until > now()
    LIMIT 1;

    IF FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'DEVICE_BLOCKED',
            'message', 'Ordering from this device is blocked. Please speak with staff.'
        );
    END IF;

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;
    v_has_session := FOUND;

    IF v_has_session THEN
        v_clean_session_id := v_session.table_id;

        IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
            RETURN jsonb_build_object('success', false, 'code', 'SESSION_ALREADY_PAID', 'message', 'Bill is already paid. Ask staff to reset table.');
        END IF;

        IF coalesce(v_session.is_room_checked_in, false) = true OR v_session.session_mode = 'ROOM_CHECKED_IN' THEN
            RETURN jsonb_build_object('success', false, 'code', 'ROOM_PIN_REQUIRED', 'message', 'Rooms require 4-digit check-in PIN verification.');
        END IF;

        IF v_session.host_device_id IS NOT NULL THEN
            IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
                RETURN jsonb_build_object('success', false, 'code', 'TABLE_ADMIN_LOCKED', 'message', 'Ordering is paused for this table.');
            ELSIF v_session.host_claim_secret IS NOT NULL
              AND v_clean_host_secret <> ''
              AND v_clean_host_secret = v_session.host_claim_secret THEN
                v_host_secret := v_session.host_claim_secret;
            ELSE
                RETURN jsonb_build_object('success', false, 'code', 'HOST_ALREADY_ACTIVE', 'message', 'Host Active — ask table host to order');
            END IF;
        END IF;

        v_is_pre_approved := (coalesce(v_session.session_mode, 'IDLE') = 'PRE_APPROVED');
    END IF;

    IF NOT v_is_pre_approved AND v_host_secret = '' THEN
        BEGIN
            SELECT NULLIF(hc.rules_data::text, '')::jsonb ->> 'requireFirstOrderApproval'
            INTO v_req_approval_flag
            FROM public.hotel_config hc
            WHERE lower(hc.id) = lower(v_clean_hotel_id)
            LIMIT 1;
        EXCEPTION WHEN OTHERS THEN
            v_req_approval_flag := NULL;
        END;

        IF lower(trim(coalesce(v_req_approval_flag, 'true'))) <> 'false' THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'APPROVAL_REQUIRED',
                'message', 'First order at this table requires counter approval.'
            );
        END IF;
    END IF;

    IF v_host_secret = '' THEN
        v_host_secret := replace(pg_catalog.gen_random_uuid()::text, '-', '')
            || substring(md5(random()::text || clock_timestamp()::text || v_clean_device_id), 1, 16);
    END IF;

    IF v_has_session THEN
        UPDATE public.table_sessions
        SET host_device_id = v_clean_device_id,
            host_claim_secret = v_host_secret,
            session_mode = 'HOST_LOCKED',
            host_verified_at = coalesce(host_verified_at, now()),
            pending_device_id = NULL,
            pending_claim_secret = NULL,
            pending_expires_at = NULL
        WHERE table_id = v_clean_session_id;
    ELSE
        INSERT INTO public.table_sessions (
            table_id, live_bill, discount_claimed, waiter_bell, payment_status,
            host_device_id, host_claim_secret, session_mode, host_verified_at
        )
        VALUES (
            v_clean_session_id, '[]'::jsonb, 0, false, 'PENDING',
            v_clean_device_id, v_host_secret, 'HOST_LOCKED', now()
        );
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'HOST_CLAIMED',
        'table_id', v_ctx.public_table_id,
        'host_secret', v_host_secret
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.claim_table_host_direct(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_table_host_direct(text, text, text) TO anon, authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 8. Companion Helper RPC: cancel_pending_first_order
--    Allows only the pending secret holder (with valid QR token) to cancel its WAITING_APPROVAL request
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.cancel_pending_first_order(text, text, text);
DROP FUNCTION IF EXISTS public.cancel_pending_first_order(text, text, text, text);
DROP FUNCTION IF EXISTS public.cancel_pending_first_order(text, text, text, text, text);
DROP FUNCTION IF EXISTS public.cancel_pending_first_order(text, text, text, text, text, text);
CREATE OR REPLACE FUNCTION public.cancel_pending_first_order(
    p_qr_token text DEFAULT '',
    p_device_id text DEFAULT '',
    p_host_secret text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_session record;
    v_session_suffix text;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    IF v_clean_device_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT');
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
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF NOT FOUND
       OR upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID'
       OR v_session.session_mode <> 'WAITING_APPROVAL'
       OR v_session.pending_claim_secret IS NULL
       OR v_clean_host_secret = ''
       OR v_session.pending_claim_secret <> v_clean_host_secret THEN
        RETURN jsonb_build_object('success', false, 'code', 'NOT_PENDING_OWNER');
    END IF;

    v_session_suffix := substring(v_session.table_id from length(v_clean_hotel_id) + 2);
    UPDATE public.active_orders
    SET status = 'CANCELLED'
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND status = 'WAITING_APPROVAL'
      AND (
          lower(table_id) = lower(v_session_suffix)
          OR lower(table_id) = lower(v_session.table_id)
      );

    UPDATE public.table_sessions
    SET session_mode = 'IDLE',
        pending_device_id = NULL,
        pending_claim_secret = NULL,
        pending_expires_at = NULL
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object('success', true, 'code', 'CANCELLED', 'table_id', v_ctx.public_table_id);
END;
$$;

REVOKE ALL ON FUNCTION public.cancel_pending_first_order(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cancel_pending_first_order(text, text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 9. Companion Helper RPC: submit_verified_host_order
--    Server-side verification for subsequent orders by a Verified Host (with valid QR token + host secret)
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, integer, text);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, text, text);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, integer, text);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, integer, text, numeric);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, text, text, integer);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, text, text, integer, numeric);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, text, text, integer, numeric, text);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, text, text, integer, numeric, text, text);
CREATE OR REPLACE FUNCTION public.submit_verified_host_order(
    p_qr_token text DEFAULT ''::text,
    p_device_id text DEFAULT ''::text,
    p_dish_name text DEFAULT ''::text,
    p_size text DEFAULT 'M'::text,
    p_qty integer DEFAULT 1,
    p_host_secret text DEFAULT ''::text,
    p_expected_unit_price numeric DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_qty integer := p_qty;
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_clean_order_table text := '';
    v_price_check jsonb;
    v_resolved_price numeric;
    v_line_total numeric := 0;
    v_cfg_version bigint := 1;
    v_totals jsonb := '{}'::jsonb;
    v_session public.table_sessions%ROWTYPE;
    v_block record;
    v_order_id uuid;
    v_bill jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_found boolean := false;
    v_idx integer;
    v_session_suffix text;
    v_recent_orders integer := 0;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    IF v_clean_device_id = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Missing order parameters.',
            'server_time', now()
        );
    END IF;

    IF v_qty IS NULL OR v_qty < 1 OR v_qty > 50 THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_QUANTITY',
            'message', 'Order quantity must be between 1 and 50.',
            'server_time', now()
        );
    END IF;

    SELECT *
    INTO v_ctx
    FROM public._resolve_qr_token_context(v_clean_token)
    LIMIT 1;

    IF NOT FOUND OR coalesce(v_ctx.real_hotel_id, '') = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    v_clean_hotel_id := v_ctx.real_hotel_id;
    v_clean_session_id := v_ctx.canonical_table_id;
    v_clean_order_table := v_ctx.table_key;
    v_session_suffix := substring(v_clean_session_id FROM length(v_clean_hotel_id) + 2);

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel_id) || ':' || lower(replace(v_session_suffix, '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT blocked_until
    INTO v_block
    FROM public.blocked_order_devices
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND device_id = v_clean_device_id
      AND blocked_until > now()
    LIMIT 1;

    IF FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'DEVICE_BLOCKED',
            'message', 'Ordering from this device is blocked.',
            'server_time', now()
        );
    END IF;

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_VERIFIED_HOST',
            'message', 'Only the Verified Host can send orders directly.',
            'server_time', now()
        );
    END IF;

    IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'SESSION_ALREADY_PAID',
            'message', 'This bill is already paid. Ask staff to reset the table for new orders.',
            'server_time', now()
        );
    END IF;

    IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'TABLE_ADMIN_LOCKED',
            'message', 'Ordering is paused for this table. Please ask staff.',
            'server_time', now()
        );
    END IF;

    IF v_session.host_claim_secret IS NULL
       OR v_clean_host_secret = ''
       OR v_session.host_claim_secret IS DISTINCT FROM v_clean_host_secret THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_VERIFIED_HOST',
            'message', 'Only the Verified Host can send orders directly.',
            'server_time', now()
        );
    END IF;

    SELECT count(*)
    INTO v_recent_orders
    FROM public.active_orders ao
    WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_clean_hotel_id)
      AND ao.status <> 'CANCELLED'
      AND ao.created_at > now() - interval '60 seconds'
      AND lower(replace(
          CASE
              WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel_id) + 1
                   AND lower(left(ao.table_id, length(v_clean_hotel_id) + 1)) = lower(v_clean_hotel_id) || '_'
                  THEN substring(ao.table_id FROM length(v_clean_hotel_id) + 2)
              ELSE coalesce(ao.table_id, '')
          END,
          '-', '_'
      )) = lower(replace(v_session_suffix, '-', '_'));

    IF v_recent_orders >= 5 THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'ORDER_RATE_LIMITED',
            'message', 'Too many orders placed in a short time. Please wait a minute before ordering again.',
            'server_time', now()
        );
    END IF;

    v_price_check := public._resolve_validated_menu_item_price(
        v_clean_hotel_id,
        v_clean_dish,
        v_clean_size,
        true,
        p_expected_unit_price
    );
    v_cfg_version := coalesce((v_price_check ->> 'config_version')::bigint, 1);

    IF NOT coalesce((v_price_check ->> 'ok')::boolean, false) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', coalesce(v_price_check ->> 'code', 'INVALID_DISH'),
            'message', coalesce(v_price_check ->> 'message', 'Dish cannot be ordered right now.'),
            'item_name', coalesce(v_price_check ->> 'item_name', v_clean_dish),
            'config_version', v_cfg_version,
            'server_time', now()
        );
    END IF;

    v_clean_dish := v_price_check ->> 'dish_name';
    v_resolved_price := (v_price_check ->> 'unit_price')::numeric;
    v_line_total := round(v_resolved_price * v_qty, 2);

    INSERT INTO public.active_orders (hotel_id, table_id, status)
    VALUES (v_clean_hotel_id, v_clean_order_table, 'PENDING')
    RETURNING id INTO v_order_id;

    INSERT INTO public.order_items (order_id, dish_name, size, qty, unit_price)
    VALUES (v_order_id, v_clean_dish, v_clean_size, v_qty, v_resolved_price);

    v_bill := CASE
        WHEN jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb
        ELSE '[]'::jsonb
    END;

    FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1
    LOOP
        v_elem := v_bill -> v_idx;
        IF NOT v_found
           AND lower(trim(coalesce(v_elem ->> 'name', ''))) = lower(v_clean_dish)
           AND upper(coalesce(v_elem ->> 'size', 'M')) = v_clean_size THEN
            v_elem := jsonb_set(v_elem, '{price}', to_jsonb(v_resolved_price));
            v_elem := jsonb_set(
                v_elem,
                '{qty}',
                to_jsonb(
                    CASE
                        WHEN trim(coalesce(v_elem ->> 'qty', '')) ~ '^\d+$'
                            THEN (v_elem ->> 'qty')::integer
                        ELSE 0
                    END + v_qty
                )
            );
            v_found := true;
        END IF;
        v_new_bill := v_new_bill || jsonb_build_array(v_elem);
    END LOOP;

    IF NOT v_found THEN
        v_new_bill := v_new_bill || jsonb_build_array(
            jsonb_build_object('name', v_clean_dish, 'size', v_clean_size, 'price', v_resolved_price, 'qty', v_qty)
        );
    END IF;

    UPDATE public.table_sessions
    SET live_bill = v_new_bill
    WHERE table_id = v_session.table_id;

    v_totals := public._calculate_server_bill_totals(
        v_clean_hotel_id,
        v_new_bill,
        coalesce(v_session.discount_claimed, 0)
    );

    RETURN jsonb_build_object(
        'success', true,
        'code', 'ORDERED',
        'order_id', v_order_id,
        'table_id', v_ctx.public_table_id,
        'unit_price', v_resolved_price,
        'line_total', v_line_total,
        'totals', v_totals,
        'config_version', v_cfg_version,
        'server_time', now(),
        'live_bill', v_new_bill
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.submit_verified_host_order(text, text, text, text, integer, text, numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.submit_verified_host_order(text, text, text, text, integer, text, numeric) TO anon, authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 10. Anti-Spoof & Tenant-Isolation Trigger on table_sessions
--     Prevents anon browser clients from modifying host/check-in/payment/discount
--     columns or deleting rows outside SECURITY DEFINER RPCs, prevents
--     authenticated owners from mutating other tenants' rows, and auto-clears
--     host_claim_secret / pending_claim_secret when host or pending locks reset.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.protect_table_sessions_security_columns() CASCADE;
CREATE OR REPLACE FUNCTION public.protect_table_sessions_security_columns()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_escaped_prefix text;
    v_target_table_id text;
BEGIN
    IF current_setting('app.restroflow_rpc', true) IS DISTINCT FROM '1' THEN
        IF auth.role() = 'anon' THEN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Forbidden: anon cannot delete table_sessions';
            ELSIF TG_OP = 'INSERT' THEN
                NEW.live_bill := '[]'::jsonb;
                NEW.host_device_id := NULL;
                NEW.host_claim_secret := NULL;
                NEW.session_mode := 'IDLE';
                NEW.pending_device_id := NULL;
                NEW.pending_claim_secret := NULL;
                NEW.pending_expires_at := NULL;
                NEW.host_verified_at := NULL;
                NEW.is_room_checked_in := false;
                NEW.discount_claimed := 0;
                NEW.payment_status := 'PENDING';
            ELSIF TG_OP = 'UPDATE' THEN
                NEW.live_bill := OLD.live_bill;
                NEW.host_device_id := OLD.host_device_id;
                NEW.host_claim_secret := OLD.host_claim_secret;
                NEW.session_mode := OLD.session_mode;
                NEW.pending_device_id := OLD.pending_device_id;
                NEW.pending_claim_secret := OLD.pending_claim_secret;
                NEW.pending_expires_at := OLD.pending_expires_at;
                NEW.host_verified_at := OLD.host_verified_at;
                NEW.is_room_checked_in := OLD.is_room_checked_in;
                NEW.discount_claimed := OLD.discount_claimed;
                NEW.payment_status := OLD.payment_status;
            END IF;
        ELSIF auth.role() = 'authenticated' AND NOT v_is_founder THEN
            v_target_table_id := lower(trim(coalesce(CASE WHEN TG_OP = 'DELETE' THEN OLD.table_id ELSE NEW.table_id END, '')));
            v_escaped_prefix := replace(replace(replace(v_caller_email, '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
            IF v_caller_email = '' OR v_target_table_id NOT LIKE v_escaped_prefix ESCAPE '\' THEN
                RAISE EXCEPTION 'Forbidden: cross-tenant table_sessions mutation denied';
            END IF;

            IF TG_OP = 'INSERT' THEN
                NEW.host_claim_secret := NULL;
                NEW.pending_claim_secret := NULL;
            ELSIF TG_OP = 'UPDATE' THEN
                IF NEW.host_device_id IS NULL
                   OR NEW.host_device_id = 'ADMIN_LOCKED'
                   OR NEW.host_device_id IS DISTINCT FROM OLD.host_device_id THEN
                    NEW.host_claim_secret := NULL;
                ELSE
                    NEW.host_claim_secret := OLD.host_claim_secret;
                END IF;

                IF NEW.pending_device_id IS NULL
                   OR NEW.session_mode <> 'WAITING_APPROVAL'
                   OR NEW.pending_device_id IS DISTINCT FROM OLD.pending_device_id THEN
                    NEW.pending_claim_secret := NULL;
                ELSE
                    NEW.pending_claim_secret := OLD.pending_claim_secret;
                END IF;
            END IF;
        END IF;
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_table_sessions_security_columns ON public.table_sessions;
CREATE TRIGGER trg_protect_table_sessions_security_columns
    BEFORE INSERT OR UPDATE OR DELETE ON public.table_sessions
    FOR EACH ROW
    EXECUTE FUNCTION public.protect_table_sessions_security_columns();

-- ----------------------------------------------------------------------------
-- 11. Atomic Pending Item Cancellation RPC (Host Verified)
--     Ensures anon cannot arbitrarily edit active_orders/live_bill outside
--     server-verified PENDING items owned by the Verified Host secret.
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.cancel_pending_invoice_item(text, text, text, text, text);
DROP FUNCTION IF EXISTS public.cancel_pending_invoice_item(text, text, text, text, text, text);
DROP FUNCTION IF EXISTS public.cancel_pending_invoice_item(text, text, text, text, text, text, text);
DROP FUNCTION IF EXISTS public.cancel_pending_invoice_item(text, text, text, text, text, text, text, text);
CREATE OR REPLACE FUNCTION public.cancel_pending_invoice_item(
    p_qr_token text DEFAULT '',
    p_device_id text DEFAULT '',
    p_dish_name text DEFAULT '',
    p_size text DEFAULT 'M',
    p_host_secret text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_token text := trim(coalesce(p_qr_token, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_clean_host_secret text := trim(coalesce(p_host_secret, ''));
    v_ctx record;
    v_clean_hotel_id text := '';
    v_clean_session_id text := '';
    v_session record;
    v_item_row record;
    v_remaining_cnt integer := 0;
    v_cancel_qty integer := 1;
    v_bill jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_idx integer;
    v_updated boolean := false;
    v_next_qty integer;
    v_session_suffix text;
BEGIN
    IF v_clean_token = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_TOKEN', 'message', 'Please scan the QR code on your table.');
    END IF;

    IF v_clean_device_id = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing parameters.');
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
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'code', 'SESSION_NOT_FOUND', 'message', 'Active session not found.');
    END IF;

    IF upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN
        RETURN jsonb_build_object('success', false, 'code', 'SESSION_ALREADY_PAID', 'message', 'Bill is already settled and cannot be modified.');
    END IF;

    IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object('success', false, 'code', 'TABLE_ADMIN_LOCKED', 'message', 'Ordering is paused for this table.');
    END IF;

    IF v_session.host_claim_secret IS NULL
       OR v_clean_host_secret = ''
       OR v_session.host_claim_secret IS DISTINCT FROM v_clean_host_secret THEN
        RETURN jsonb_build_object('success', false, 'code', 'NOT_VERIFIED_HOST', 'message', 'Only the Verified Host can cancel pending items.');
    END IF;

    v_session_suffix := substring(v_session.table_id from length(v_clean_hotel_id) + 2);
    SELECT oi.id AS item_id, oi.order_id, oi.qty
    INTO v_item_row
    FROM public.order_items oi
    JOIN public.active_orders ao ON ao.id = oi.order_id
    WHERE lower(coalesce(ao.hotel_id, '')) = lower(v_clean_hotel_id)
      AND ao.status = 'PENDING'
      AND (
          lower(coalesce(ao.table_id, '')) = lower(v_session_suffix)
          OR lower(coalesce(ao.table_id, '')) = lower(v_session.table_id)
      )
      AND lower(trim(coalesce(oi.dish_name, ''))) = lower(v_clean_dish)
      AND upper(coalesce(nullif(trim(oi.size), ''), 'M')) = v_clean_size
    ORDER BY ao.created_at DESC
    LIMIT 1
    FOR UPDATE OF ao, oi;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'COOKING_STARTED',
            'message', 'Kitchen has already started cooking! Please call Reception if needed.'
        );
    END IF;

    v_cancel_qty := greatest(1, coalesce(v_item_row.qty, 1));

    DELETE FROM public.order_items WHERE id = v_item_row.item_id;

    SELECT count(*) INTO v_remaining_cnt
    FROM public.order_items
    WHERE order_id = v_item_row.order_id;

    IF v_remaining_cnt = 0 THEN
        UPDATE public.active_orders
        SET status = 'CANCELLED'
        WHERE id = v_item_row.order_id;
    END IF;

    v_bill := CASE
        WHEN jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb
        ELSE '[]'::jsonb
    END;

    FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1
    LOOP
        v_elem := v_bill -> v_idx;
        IF NOT v_updated
           AND lower(trim(coalesce(v_elem ->> 'name', ''))) = lower(v_clean_dish)
           AND upper(coalesce(v_elem ->> 'size', 'M')) = v_clean_size THEN
            v_updated := true;
            v_next_qty := coalesce((v_elem ->> 'qty')::integer, 0) - v_cancel_qty;
            IF v_next_qty > 0 THEN
                v_elem := jsonb_set(v_elem, '{qty}', to_jsonb(v_next_qty));
                v_new_bill := v_new_bill || jsonb_build_array(v_elem);
            END IF;
        ELSE
            v_new_bill := v_new_bill || jsonb_build_array(v_elem);
        END IF;
    END LOOP;

    UPDATE public.table_sessions
    SET live_bill = v_new_bill
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'CANCELLED_ITEM',
        'table_id', v_ctx.public_table_id,
        'cancelled_qty', v_cancel_qty,
        'live_bill', v_new_bill
    );
END;
$$;

REVOKE ALL ON FUNCTION public.cancel_pending_invoice_item(text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cancel_pending_invoice_item(text, text, text, text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 12. Strict Tenant & Role RLS Policies on Sensitive Tables
-- ----------------------------------------------------------------------------

-- Ensure RLS is enabled on ALL public tables and remove any permissive TRUE policies
DO $$
DECLARE
    v_tbl record;
    v_pol record;
BEGIN
    FOR v_tbl IN
        SELECT tablename
        FROM pg_catalog.pg_tables
        WHERE schemaname = 'public'
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', v_tbl.tablename);
    END LOOP;

    FOR v_pol IN
        SELECT policyname, tablename
        FROM pg_catalog.pg_policies
        WHERE schemaname = 'public'
          AND (
              trim(coalesce(qual, '')) IN ('true', '(true)')
              OR trim(coalesce(with_check, '')) IN ('true', '(true)')
          )
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', v_pol.policyname, v_pol.tablename);
    END LOOP;
END $$;

REVOKE ALL ON public.room_access_pins FROM PUBLIC, anon;
REVOKE ALL ON public.blocked_order_devices FROM PUBLIC, anon;
REVOKE ALL ON public.table_qr_tokens FROM PUBLIC, anon;

DROP POLICY IF EXISTS "Owner manage own room_access_pins" ON public.room_access_pins;
CREATE POLICY "Owner manage own room_access_pins"
    ON public.room_access_pins
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    );

DROP POLICY IF EXISTS "Admin full access to own blocked_order_devices" ON public.blocked_order_devices;
DROP POLICY IF EXISTS "Owner manage own blocked_order_devices" ON public.blocked_order_devices;
CREATE POLICY "Owner manage own blocked_order_devices"
    ON public.blocked_order_devices
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    );

-- table_sessions: anon direct access is revoked completely to prevent table enumeration,
-- bell spoofing, or reading another table's bill. Customers resolve/read/ring ONLY via
-- secret-token SECURITY DEFINER RPCs. Authenticated owners manage only their own exact prefix rows.
ALTER TABLE public.table_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.table_sessions FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.table_sessions TO authenticated;

DROP POLICY IF EXISTS "Public read table_sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Anon bell signal insert table_sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Anon bell signal update table_sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Owner manage own table sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Owner manage own table_sessions" ON public.table_sessions;

CREATE POLICY "Owner manage own table_sessions"
    ON public.table_sessions
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND length(table_id) > length(trim(coalesce(auth.jwt() ->> 'email', ''))) + 1
            AND lower(left(table_id, length(trim(coalesce(auth.jwt() ->> 'email', ''))) + 1))
                = lower(trim(coalesce(auth.jwt() ->> 'email', ''))) || '_'
        )
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND length(table_id) > length(trim(coalesce(auth.jwt() ->> 'email', ''))) + 1
            AND lower(left(table_id, length(trim(coalesce(auth.jwt() ->> 'email', ''))) + 1))
                = lower(trim(coalesce(auth.jwt() ->> 'email', ''))) || '_'
        )
    );

-- active_orders: revoke anon direct read/write completely;
-- customers read own orders via get_customer_table_invoice RPC with p_qr_token
ALTER TABLE public.active_orders ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.active_orders FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.active_orders TO authenticated;

DROP POLICY IF EXISTS "Public read active_orders" ON public.active_orders;
DROP POLICY IF EXISTS "Owner manage own active_orders" ON public.active_orders;

CREATE POLICY "Owner manage own active_orders"
    ON public.active_orders
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    );

-- order_items: revoke anon direct read/write; authenticated owners manage only items on own active_orders
ALTER TABLE public.order_items ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.order_items FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.order_items TO authenticated;

DROP POLICY IF EXISTS "Public read order_items" ON public.order_items;
DROP POLICY IF EXISTS "Owner manage own order_items" ON public.order_items;

CREATE POLICY "Owner manage own order_items"
    ON public.order_items
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.active_orders ao
                WHERE ao.id = order_id
                  AND lower(ao.hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
            )
        )
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND EXISTS (
                SELECT 1
                FROM public.active_orders ao
                WHERE ao.id = order_id
                  AND lower(ao.hotel_id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
            )
        )
    );

-- hotel_config: revoke ALL anon privileges (customers fetch strictly via get_customer_hotel_config RPC);
-- authenticated owners manage ONLY their own row; Founder retains global read/manage access.
ALTER TABLE public.hotel_config ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.hotel_config FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.hotel_config TO authenticated;

DROP POLICY IF EXISTS "Public read hotel_config" ON public.hotel_config;
DROP POLICY IF EXISTS "Owner manage own hotel_config" ON public.hotel_config;

CREATE POLICY "Owner manage own hotel_config"
    ON public.hotel_config
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    );

-- Trigger: protect hotelUpiVpa in hotel_config.rules_data unless Founder or 1-Time vpa_edit_permission = 'GRANTED'
DROP FUNCTION IF EXISTS public.protect_hotel_config_vpa_security() CASCADE;
CREATE OR REPLACE FUNCTION public.protect_hotel_config_vpa_security()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_old_vpa text := '';
    v_new_vpa text := '';
    v_vpa_perm text := NULL;
    v_legacy_label text := NULL;
BEGIN
    IF pg_catalog.current_setting('app.restroflow_rpc', true) = '1' OR v_is_founder THEN
        RETURN NEW;
    END IF;

    BEGIN
        v_new_vpa := trim(coalesce(NULLIF(NEW.rules_data::text, '')::jsonb ->> 'hotelUpiVpa', ''));
    EXCEPTION WHEN OTHERS THEN
        v_new_vpa := '';
    END;

    IF TG_OP = 'INSERT' THEN
        IF v_new_vpa <> '' THEN
            SELECT s.vpa_edit_permission, s.founder_label
            INTO v_vpa_perm, v_legacy_label
            FROM public.subscriptions s
            WHERE lower(s.id) = lower(NEW.id)
            FOR UPDATE;

            IF NOT FOUND OR (coalesce(v_vpa_perm, 'LOCKED') <> 'GRANTED' AND coalesce(v_legacy_label, '') <> 'VPA_EDIT_GRANTED') THEN
                RAISE EXCEPTION 'Forbidden: payout VPA updates require Founder authorization (1-time VPA edit grant)';
            END IF;

            UPDATE public.subscriptions
            SET vpa_edit_permission = 'LOCKED'
            WHERE lower(id) = lower(NEW.id);
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        BEGIN
            v_old_vpa := trim(coalesce(NULLIF(OLD.rules_data::text, '')::jsonb ->> 'hotelUpiVpa', ''));
        EXCEPTION WHEN OTHERS THEN
            v_old_vpa := '';
        END;

        IF v_new_vpa IS DISTINCT FROM v_old_vpa THEN
            SELECT s.vpa_edit_permission, s.founder_label
            INTO v_vpa_perm, v_legacy_label
            FROM public.subscriptions s
            WHERE lower(s.id) = lower(NEW.id)
            FOR UPDATE;

            IF NOT FOUND OR (coalesce(v_vpa_perm, 'LOCKED') <> 'GRANTED' AND coalesce(v_legacy_label, '') <> 'VPA_EDIT_GRANTED') THEN
                RAISE EXCEPTION 'Forbidden: payout VPA updates require Founder authorization (1-time VPA edit grant)';
            END IF;

            UPDATE public.subscriptions
            SET vpa_edit_permission = 'LOCKED'
            WHERE lower(id) = lower(NEW.id);
        END IF;
        RETURN NEW;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_hotel_config_vpa_security ON public.hotel_config;
CREATE TRIGGER trg_protect_hotel_config_vpa_security
    BEFORE INSERT OR UPDATE ON public.hotel_config
    FOR EACH ROW
    EXECUTE FUNCTION public.protect_hotel_config_vpa_security();

-- subscriptions: dedicate vpa_edit_permission ('LOCKED' | 'GRANTED') so founder_label never collides with VPA lock flags.
ALTER TABLE public.subscriptions
    ADD COLUMN IF NOT EXISTS vpa_edit_permission text NOT NULL DEFAULT 'LOCKED';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'subscriptions_vpa_edit_permission_check'
          AND conrelid = 'public.subscriptions'::regclass
    ) THEN
        ALTER TABLE public.subscriptions
            ADD CONSTRAINT subscriptions_vpa_edit_permission_check
            CHECK (vpa_edit_permission IN ('LOCKED', 'GRANTED'));
    END IF;
END $$;

-- subscriptions: deny anon completely; owner can read own row & insert ONLY initial 'trialing' row
-- (capped at <= 30 days, founder_label forced NULL, vpa_edit_permission forced 'LOCKED'); only Founder can update/delete subscriptions.
ALTER TABLE public.subscriptions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.subscriptions FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.subscriptions TO authenticated;

DROP POLICY IF EXISTS "Owner read own subscription" ON public.subscriptions;
DROP POLICY IF EXISTS "Owner insert own initial subscription" ON public.subscriptions;
DROP POLICY IF EXISTS "Founder manage subscriptions" ON public.subscriptions;
DROP POLICY IF EXISTS "Founder delete subscriptions" ON public.subscriptions;

CREATE POLICY "Owner read own subscription"
    ON public.subscriptions
    FOR SELECT
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        )
    );

CREATE POLICY "Owner insert own initial subscription"
    ON public.subscriptions
    FOR INSERT
    TO authenticated
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            nullif(trim(coalesce(auth.jwt() ->> 'email', '')), '') IS NOT NULL
            AND lower(id) = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
            AND lower(coalesce(status, '')) = 'trialing'
            AND founder_label IS NULL
            AND coalesce(vpa_edit_permission, 'LOCKED') = 'LOCKED'
            AND coalesce(current_period_start, now()) <= now() + interval '1 day'
            AND coalesce(current_period_end, now()) <= now() + interval '30 days'
            AND coalesce(monthly_price, 0) >= 0
            AND coalesce(yearly_price, 0) >= 0
        )
    );

CREATE POLICY "Founder manage subscriptions"
    ON public.subscriptions
    FOR UPDATE
    TO authenticated
    USING (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder')
    WITH CHECK (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder');

CREATE POLICY "Founder delete subscriptions"
    ON public.subscriptions
    FOR DELETE
    TO authenticated
    USING (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder');

-- Trigger: enforce 'trialing' + trial cap + NULL founder_label + 'LOCKED' vpa_edit_permission on non-founder inserts,
-- and block any non-founder UPDATE outside trusted SECURITY DEFINER triggers/RPCs.
DROP FUNCTION IF EXISTS public.protect_subscriptions_security_columns() CASCADE;
CREATE OR REPLACE FUNCTION public.protect_subscriptions_security_columns()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
BEGIN
    IF pg_catalog.current_setting('app.restroflow_rpc', true) = '1' OR v_is_founder THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'INSERT' THEN
        NEW.status := 'trialing';
        NEW.founder_label := NULL;
        NEW.vpa_edit_permission := 'LOCKED';
        NEW.current_period_start := now();
        NEW.current_period_end := least(
            greatest(coalesce(NEW.current_period_end, now() + interval '14 days'), now()),
            now() + interval '30 days'
        );
        NEW.monthly_price := greatest(0, coalesce(NEW.monthly_price, 0));
        NEW.yearly_price := greatest(0, coalesce(NEW.yearly_price, 0));
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        IF pg_trigger_depth() > 1
           AND NEW.vpa_edit_permission IS DISTINCT FROM OLD.vpa_edit_permission
           AND NEW.vpa_edit_permission = 'LOCKED'
           AND NEW.founder_label IS NOT DISTINCT FROM OLD.founder_label
           AND NEW.status IS NOT DISTINCT FROM OLD.status
           AND NEW.current_period_end IS NOT DISTINCT FROM OLD.current_period_end
           AND NEW.monthly_price IS NOT DISTINCT FROM OLD.monthly_price
           AND NEW.yearly_price IS NOT DISTINCT FROM OLD.yearly_price THEN
            -- Allow protect_hotel_config_vpa_security nested trigger to lock vpa_edit_permission after 1-time VPA edit
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'Forbidden: subscription updates require Founder authorization';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_subscriptions_security_columns ON public.subscriptions;
CREATE TRIGGER trg_protect_subscriptions_security_columns
    BEFORE INSERT OR UPDATE ON public.subscriptions
    FOR EACH ROW
    EXECUTE FUNCTION public.protect_subscriptions_security_columns();

-- Idempotent backfill: separate legacy founder_label VPA flags into vpa_edit_permission
DO $$
BEGIN
    PERFORM set_config('app.restroflow_rpc', '1', true);
    UPDATE public.subscriptions
    SET vpa_edit_permission = CASE
            WHEN founder_label = 'VPA_EDIT_GRANTED' THEN 'GRANTED'
            ELSE coalesce(nullif(vpa_edit_permission, ''), 'LOCKED')
        END,
        founder_label = CASE
            WHEN founder_label IN ('VPA_EDIT_GRANTED', 'VPA_EDIT_LOCKED') THEN NULL
            ELSE founder_label
        END
    WHERE founder_label IN ('VPA_EDIT_GRANTED', 'VPA_EDIT_LOCKED');
END $$;

-- ----------------------------------------------------------------------------
-- 13. Server-Issued Arcade Runs & Discount Verification RPCs
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.start_arcade_session(text, text);
DROP FUNCTION IF EXISTS public.start_arcade_session(text, text, text);
DROP FUNCTION IF EXISTS public.start_arcade_session(text, text, text, text);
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
DROP FUNCTION IF EXISTS public.claim_arcade_game_discount(text, text, integer);
DROP FUNCTION IF EXISTS public.claim_arcade_game_discount(text, text, integer, text);
DROP FUNCTION IF EXISTS public.claim_arcade_game_discount(text, text, integer, text, text);
DROP FUNCTION IF EXISTS public.claim_arcade_game_discount(text, text, integer, text, text, text);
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

-- ----------------------------------------------------------------------------
-- 13B. Transactional Admin Bill/KDS RPCs & Analytics/Profile Table Lockdown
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

DO $$
BEGIN
    REVOKE ALL ON TABLE public.dish_sales_analytics FROM PUBLIC, anon;
    ALTER TABLE public.dish_sales_analytics ENABLE ROW LEVEL SECURITY;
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
EXCEPTION
    WHEN undefined_table THEN NULL;
END $$;

DO $$
BEGIN
    REVOKE ALL ON TABLE public.hotel_profiles FROM PUBLIC, anon;
    ALTER TABLE public.hotel_profiles ENABLE ROW LEVEL SECURITY;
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
EXCEPTION
    WHEN undefined_table THEN NULL;
END $$;

DO $$
BEGIN
    REVOKE ALL ON TABLE public.users FROM PUBLIC, anon;
    ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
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
EXCEPTION
    WHEN undefined_table THEN NULL;
END $$;

DROP FUNCTION IF EXISTS public.admin_append_bill_item(text, text, text, text, integer, boolean);
CREATE OR REPLACE FUNCTION public.admin_append_bill_item(
    p_hotel_id text,
    p_table_id text,
    p_dish_name text,
    p_size text DEFAULT 'M',
    p_qty integer DEFAULT 1,
    p_send_to_kds boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_clean_table text := trim(coalesce(p_table_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_qty integer := coalesce(p_qty, 1);
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_session_suffix text := '';
    v_price_check jsonb;
    v_unit_price numeric;
    v_session public.table_sessions%ROWTYPE;
    v_bill jsonb := '[]'::jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_elem_qty integer := 0;
    v_found boolean := false;
    v_idx integer;
    v_order_id uuid;
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND (v_caller_email = '' OR v_caller_email <> lower(v_clean_hotel))) THEN
        RETURN jsonb_build_object('success', false, 'code', 'UNAUTHORIZED', 'message', 'Admin authentication required.');
    END IF;

    IF v_clean_hotel = '' OR v_clean_table = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing hotel, table, or dish.');
    END IF;

    IF v_clean_size NOT IN ('S', 'M', 'L') THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_SIZE', 'message', 'Dish size must be S, M, or L.');
    END IF;

    IF v_qty < 1 OR v_qty > 50 THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_QUANTITY', 'message', 'Quantity must be between 1 and 50.');
    END IF;

    IF length(v_clean_table) <= length(v_clean_hotel) + 1
       OR lower(left(v_clean_table, length(v_clean_hotel) + 1)) <> lower(v_clean_hotel) || '_' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Table does not belong to hotel.');
    END IF;

    v_session_suffix := substring(v_clean_table FROM length(v_clean_hotel) + 2);

    v_price_check := public._resolve_validated_menu_item_price(v_clean_hotel, v_clean_dish, v_clean_size, false);
    IF NOT coalesce((v_price_check ->> 'ok')::boolean, false) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', coalesce(v_price_check ->> 'code', 'INVALID_DISH'),
            'message', coalesce(v_price_check ->> 'message', 'Dish not found in hotel menu.')
        );
    END IF;
    v_clean_dish := nullif(trim(coalesce(v_price_check ->> 'dish_name', '')), '');
    IF v_clean_dish IS NULL THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_DISH', 'message', 'Dish name cannot be empty.');
    END IF;
    v_unit_price := greatest(0::numeric, coalesce((v_price_check ->> 'unit_price')::numeric, 0));

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel) || ':' || lower(replace(v_session_suffix, '-', '_')))
    );
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT ts.*
    INTO v_session
    FROM public.table_sessions ts
    WHERE length(ts.table_id) > length(v_clean_hotel) + 1
      AND lower(left(ts.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
      AND (
          lower(trim(ts.table_id)) = lower(v_clean_table)
          OR lower(replace(substring(ts.table_id FROM length(v_clean_hotel) + 2), '-', '_'))
             = lower(replace(v_session_suffix, '-', '_'))
      )
    ORDER BY (lower(trim(ts.table_id)) = lower(v_clean_table)) DESC
    FOR UPDATE
    LIMIT 1;

    IF NOT FOUND THEN
        INSERT INTO public.table_sessions (
            table_id, live_bill, discount_claimed, waiter_bell, payment_status, session_mode
        )
        VALUES (
            v_clean_table, '[]'::jsonb, 0, false, 'PENDING', 'IDLE'
        )
        ON CONFLICT (table_id) DO NOTHING;

        SELECT ts.*
        INTO v_session
        FROM public.table_sessions ts
        WHERE ts.table_id = v_clean_table
           OR lower(trim(ts.table_id)) = lower(v_clean_table)
        ORDER BY (ts.table_id = v_clean_table) DESC
        FOR UPDATE
        LIMIT 1;

        IF NOT FOUND THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'SESSION_INIT_FAILED',
                'message', 'Unable to initialize table session row.'
            );
        END IF;
    END IF;

    v_clean_table := v_session.table_id;
    IF length(v_clean_table) > length(v_clean_hotel) + 1
       AND lower(left(v_clean_table, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_' THEN
        v_session_suffix := substring(v_clean_table FROM length(v_clean_hotel) + 2);
    END IF;

    v_bill := CASE
        WHEN v_session.live_bill IS NOT NULL AND jsonb_typeof(v_session.live_bill::jsonb) = 'array'
            THEN v_session.live_bill::jsonb
        ELSE '[]'::jsonb
    END;

    FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1
    LOOP
        v_elem := v_bill -> v_idx;
        IF v_elem IS NULL OR jsonb_typeof(v_elem) <> 'object' THEN
            CONTINUE;
        END IF;
        IF NOT v_found
           AND lower(trim(coalesce(v_elem ->> 'name', ''))) = lower(v_clean_dish)
           AND upper(coalesce(nullif(trim(v_elem ->> 'size'), ''), 'M')) = v_clean_size THEN
            v_elem_qty := CASE
                WHEN trim(coalesce(v_elem ->> 'qty', '')) ~ '^\d+$'
                    THEN (v_elem ->> 'qty')::integer
                ELSE 0
            END;
            v_elem := jsonb_set(v_elem, '{qty}', to_jsonb(greatest(1, v_elem_qty + v_qty)));
            v_found := true;
        END IF;
        v_new_bill := v_new_bill || jsonb_build_array(v_elem);
    END LOOP;

    IF NOT v_found THEN
        v_new_bill := v_new_bill || jsonb_build_array(
            jsonb_build_object('name', v_clean_dish, 'size', v_clean_size, 'price', v_unit_price, 'qty', v_qty)
        );
    END IF;

    UPDATE public.table_sessions
    SET live_bill = v_new_bill,
        payment_status = CASE WHEN upper(coalesce(v_session.payment_status, '')) = 'SUCCESS_PAID' THEN 'PENDING' ELSE payment_status END
    WHERE table_id = v_session.table_id;

    IF coalesce(p_send_to_kds, false) THEN
        INSERT INTO public.active_orders (hotel_id, table_id, status)
        VALUES (v_clean_hotel, v_session_suffix, 'PENDING')
        RETURNING id INTO v_order_id;

        INSERT INTO public.order_items (order_id, dish_name, size, qty, unit_price)
        VALUES (v_order_id, v_clean_dish, v_clean_size, v_qty, v_unit_price);
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'ADMIN_ITEM_ADDED',
        'table_id', v_clean_table,
        'order_id', v_order_id,
        'live_bill', v_new_bill,
        'discount_claimed', coalesce(v_session.discount_claimed, 0)
    );
EXCEPTION
    WHEN unique_violation OR foreign_key_violation OR not_null_violation OR check_violation THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', SQLSTATE,
            'message', SQLERRM
        );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_append_bill_item(text, text, text, text, integer, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_append_bill_item(text, text, text, text, integer, boolean) TO authenticated;

DROP FUNCTION IF EXISTS public.admin_remove_bill_item(text, text, text, integer, uuid, uuid, text, text);
CREATE OR REPLACE FUNCTION public.admin_remove_bill_item(
    p_hotel_id text,
    p_table_id text,
    p_removal_type text,
    p_ledger_index integer DEFAULT NULL,
    p_order_id uuid DEFAULT NULL,
    p_item_id uuid DEFAULT NULL,
    p_dish_name text DEFAULT '',
    p_size text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_clean_hotel text := trim(coalesce(p_hotel_id, ''));
    v_clean_table text := trim(coalesce(p_table_id, ''));
    v_type text := upper(trim(coalesce(p_removal_type, '')));
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_session_suffix text := '';
    v_session record;
    v_bill jsonb := '[]'::jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_removed_elem jsonb := NULL;
    v_removed_dish text := trim(coalesce(p_dish_name, ''));
    v_removed_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_rem_qty integer := 1;
    v_idx integer;
    v_ko record;
    v_ki record;
    v_touched_oids uuid[] := ARRAY[]::uuid[];
    v_oid uuid;
    v_rem_cnt integer := 0;
BEGIN
    IF auth.role() <> 'authenticated' OR (NOT v_is_founder AND (v_caller_email = '' OR v_caller_email <> lower(v_clean_hotel))) THEN
        RETURN jsonb_build_object('success', false, 'code', 'UNAUTHORIZED', 'message', 'Admin authentication required.');
    END IF;

    IF v_clean_hotel = '' OR v_type NOT IN ('LEDGER', 'KDS') THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Invalid removal parameters.');
    END IF;

    PERFORM set_config('app.restroflow_rpc', '1', true);

    IF v_type = 'KDS' THEN
        IF p_item_id IS NULL OR p_order_id IS NULL THEN
            RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing KDS order or item identifier.');
        END IF;

        DELETE FROM public.order_items oi
        USING public.active_orders ao
        WHERE oi.id = p_item_id
          AND oi.order_id = p_order_id
          AND ao.id = oi.order_id
          AND lower(ao.hotel_id) = lower(v_clean_hotel);

        SELECT count(*) INTO v_rem_cnt FROM public.order_items WHERE order_id = p_order_id;
        IF v_rem_cnt = 0 THEN
            DELETE FROM public.active_orders WHERE id = p_order_id AND lower(hotel_id) = lower(v_clean_hotel);
        END IF;

        RETURN jsonb_build_object('success', true, 'code', 'KDS_ITEM_REMOVED');
    END IF;

    -- LEDGER Removal
    IF length(v_clean_table) <= length(v_clean_hotel) + 1
       OR lower(left(v_clean_table, length(v_clean_hotel) + 1)) <> lower(v_clean_hotel) || '_' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Table does not belong to hotel.');
    END IF;
    v_session_suffix := substring(v_clean_table FROM length(v_clean_hotel) + 2);

    PERFORM pg_advisory_xact_lock(
        hashtext(lower(v_clean_hotel) || ':' || lower(replace(v_session_suffix, '-', '_')))
    );

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE length(table_id) > length(v_clean_hotel) + 1
      AND lower(left(table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
      AND (
          lower(table_id) = lower(v_clean_table)
          OR lower(replace(substring(table_id FROM length(v_clean_hotel) + 2), '-', '_'))
             = lower(replace(v_session_suffix, '-', '_'))
      )
    ORDER BY (lower(table_id) = lower(v_clean_table)) DESC
    FOR UPDATE
    LIMIT 1;

    IF FOUND THEN
        v_bill := CASE WHEN jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb ELSE '[]'::jsonb END;
        IF p_ledger_index IS NOT NULL AND p_ledger_index >= 0 AND p_ledger_index < jsonb_array_length(v_bill) THEN
            v_removed_elem := v_bill -> p_ledger_index;
            v_removed_dish := trim(coalesce(v_removed_elem ->> 'name', v_removed_dish));
            v_removed_size := upper(coalesce(nullif(trim(coalesce(v_removed_elem ->> 'size', '')), ''), v_removed_size, 'M'));
            v_rem_qty := greatest(1, coalesce((v_removed_elem ->> 'qty')::integer, 1));

            FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1 LOOP
                IF v_idx <> p_ledger_index THEN
                    v_new_bill := v_new_bill || jsonb_build_array(v_bill -> v_idx);
                END IF;
            END LOOP;

            UPDATE public.table_sessions
            SET live_bill = v_new_bill,
                discount_claimed = CASE WHEN jsonb_array_length(v_new_bill) = 0 THEN 0 ELSE discount_claimed END
            WHERE table_id = v_session.table_id;

            FOR v_ko IN
                SELECT ao.id
                FROM public.active_orders ao
                WHERE lower(ao.hotel_id) = lower(v_clean_hotel)
                  AND ao.status = 'PENDING'
                  AND lower(replace(
                      CASE
                          WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel) + 1
                               AND lower(left(ao.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
                              THEN substring(ao.table_id FROM length(v_clean_hotel) + 2)
                          ELSE coalesce(ao.table_id, '')
                      END,
                      '-', '_'
                  )) = lower(replace(v_session_suffix, '-', '_'))
                ORDER BY ao.created_at DESC
                FOR UPDATE
            LOOP
                EXIT WHEN v_rem_qty <= 0;
                FOR v_ki IN
                    SELECT oi.id, oi.qty
                    FROM public.order_items oi
                    WHERE oi.order_id = v_ko.id
                      AND lower(trim(coalesce(oi.dish_name, ''))) = lower(v_removed_dish)
                      AND upper(coalesce(nullif(trim(oi.size), ''), 'M')) = v_removed_size
                    FOR UPDATE
                LOOP
                    EXIT WHEN v_rem_qty <= 0;
                    IF coalesce(v_ki.qty, 1) <= v_rem_qty THEN
                        DELETE FROM public.order_items WHERE id = v_ki.id;
                        v_rem_qty := v_rem_qty - greatest(1, coalesce(v_ki.qty, 1));
                    ELSE
                        UPDATE public.order_items SET qty = coalesce(v_ki.qty, 1) - v_rem_qty WHERE id = v_ki.id;
                        v_rem_qty := 0;
                    END IF;
                    IF NOT (v_ko.id = ANY(v_touched_oids)) THEN
                        v_touched_oids := array_append(v_touched_oids, v_ko.id);
                    END IF;
                END LOOP;
            END LOOP;

            FOREACH v_oid IN ARRAY v_touched_oids LOOP
                SELECT count(*) INTO v_rem_cnt FROM public.order_items WHERE order_id = v_oid;
                IF v_rem_cnt = 0 THEN
                    DELETE FROM public.active_orders WHERE id = v_oid;
                ELSE
                    UPDATE public.active_orders SET status = 'PENDING' WHERE id = v_oid;
                END IF;
            END LOOP;

            RETURN jsonb_build_object(
                'success', true,
                'code', 'LEDGER_ITEM_REMOVED',
                'live_bill', v_new_bill,
                'discount_claimed', CASE WHEN jsonb_array_length(v_new_bill) = 0 THEN 0 ELSE v_session.discount_claimed END
            );
        END IF;
    END IF;

    -- KDS-only fallback removal when live_bill is empty
    IF v_removed_dish <> '' THEN
        FOR v_ko IN
            SELECT ao.id
            FROM public.active_orders ao
            WHERE lower(ao.hotel_id) = lower(v_clean_hotel)
              AND ao.status NOT IN ('CANCELLED')
              AND lower(replace(
                  CASE
                      WHEN length(coalesce(ao.table_id, '')) > length(v_clean_hotel) + 1
                           AND lower(left(ao.table_id, length(v_clean_hotel) + 1)) = lower(v_clean_hotel) || '_'
                          THEN substring(ao.table_id FROM length(v_clean_hotel) + 2)
                      ELSE coalesce(ao.table_id, '')
                  END,
                  '-', '_'
              )) = lower(replace(v_session_suffix, '-', '_'))
            FOR UPDATE
        LOOP
            DELETE FROM public.order_items
            WHERE order_id = v_ko.id
              AND lower(trim(coalesce(dish_name, ''))) = lower(v_removed_dish)
              AND upper(coalesce(nullif(trim(size), ''), 'M')) = v_removed_size;
            SELECT count(*) INTO v_rem_cnt FROM public.order_items WHERE order_id = v_ko.id;
            IF v_rem_cnt = 0 THEN
                DELETE FROM public.active_orders WHERE id = v_ko.id;
            END IF;
        END LOOP;
    END IF;

    RETURN jsonb_build_object('success', true, 'code', 'LEDGER_FALLBACK_REMOVED', 'live_bill', '[]'::jsonb, 'discount_claimed', 0);
END;
$$;

REVOKE ALL ON FUNCTION public.admin_remove_bill_item(text, text, text, integer, uuid, uuid, text, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_remove_bill_item(text, text, text, integer, uuid, uuid, text, text) TO authenticated;

DROP FUNCTION IF EXISTS public.complete_kds_order_with_analytics(uuid, text);
CREATE OR REPLACE FUNCTION public.complete_kds_order_with_analytics(
    p_order_id uuid,
    p_hotel_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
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
$$;

REVOKE ALL ON FUNCTION public.complete_kds_order_with_analytics(uuid, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.complete_kds_order_with_analytics(uuid, text) TO authenticated, postgres, service_role;

-- ----------------------------------------------------------------------------
-- 13C. Idempotent Storage Bucket & RLS Hardening for Lowercase 'dishes' Bucket
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    BEGIN
        INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
        VALUES ('dishes', 'dishes', true, 524288, ARRAY['image/webp', 'image/jpeg', 'image/png'])
        ON CONFLICT (id) DO UPDATE
        SET public = true,
            file_size_limit = 524288,
            allowed_mime_types = ARRAY['image/webp', 'image/jpeg', 'image/png'];
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
        WHEN undefined_table THEN NULL;
    END;

    BEGIN
        ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
        WHEN undefined_table THEN NULL;
    END;

    BEGIN
        DROP POLICY IF EXISTS "Allow Uploads" ON storage.objects;
        DROP POLICY IF EXISTS "Allow Public Access" ON storage.objects;
        DROP POLICY IF EXISTS "Give anon users access to JPG images in folder 1d0c8ug_0" ON storage.objects;
        DROP POLICY IF EXISTS "Give anon users access to JPG images in folder 1d0c8ug_1" ON storage.objects;
        DROP POLICY IF EXISTS "Public read dishes bucket" ON storage.objects;
        DROP POLICY IF EXISTS "Owner select dishes bucket" ON storage.objects;
        DROP POLICY IF EXISTS "Owner upload dishes bucket" ON storage.objects;
        DROP POLICY IF EXISTS "Owner update dishes bucket" ON storage.objects;
        DROP POLICY IF EXISTS "Owner delete dishes bucket" ON storage.objects;

        -- public=true keeps direct /storage/v1/object/public/dishes/<path> URLs working
        -- while anon SELECT/list on storage.objects stays blocked to prevent enumeration.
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
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
        WHEN undefined_table THEN NULL;
        WHEN undefined_function THEN NULL;
    END;
END $$;

-- ----------------------------------------------------------------------------
-- 14. Ensure Realtime publication includes security & order tables idempotently
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['table_sessions', 'active_orders', 'room_access_pins']
    LOOP
        BEGIN
            EXECUTE format('ALTER PUBLICATION supabase_realtime ADD TABLE public.%I', tbl);
        EXCEPTION
            WHEN duplicate_object THEN NULL;
            WHEN undefined_object THEN NULL;
        END;
    END LOOP;
END $$;

-- ----------------------------------------------------------------------------
-- 15. Server-Side Login Attempt Rate Limiting (Brute-Force Protection)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.login_rate_limits (
    bucket_key text PRIMARY KEY,
    identifier text NOT NULL,
    device_key text NOT NULL,
    failed_attempts integer NOT NULL DEFAULT 0,
    lockout_count integer NOT NULL DEFAULT 0,
    window_started_at timestamptz NOT NULL DEFAULT now(),
    locked_until timestamptz NULL,
    last_attempt_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_login_rate_limits_identifier
    ON public.login_rate_limits (lower(identifier), last_attempt_at DESC);

ALTER TABLE public.login_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.login_rate_limits FROM PUBLIC, anon, authenticated;

DROP FUNCTION IF EXISTS public.check_login_rate_limit(text, text);
CREATE OR REPLACE FUNCTION public.check_login_rate_limit(
    p_identifier text,
    p_device_id text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_ident text := lower(trim(coalesce(p_identifier, '')));
    v_device text := coalesce(nullif(left(regexp_replace(lower(trim(coalesce(p_device_id, ''))), '[^a-z0-9_-]', '', 'g'), 64), ''), 'unknown_device');
    v_bucket text;
    v_acct_bucket text;
    v_dev_row public.login_rate_limits%ROWTYPE;
    v_acct_row public.login_rate_limits%ROWTYPE;
    v_has_dev boolean := false;
    v_has_acct boolean := false;
    v_locked_until timestamptz := NULL;
    v_active_fails integer := 0;
    v_retry_sec integer := 0;
BEGIN
    IF v_ident = '' THEN
        RETURN jsonb_build_object(
            'allowed', true,
            'is_locked', false,
            'code', 'EMPTY_IDENTIFIER',
            'failed_attempts', 0,
            'remaining_attempts', 5,
            'max_attempts', 5,
            'retry_after_sec', 0
        );
    END IF;

    v_bucket := 'dev:' || md5(v_ident) || ':' || v_device;
    v_acct_bucket := 'acct:' || md5(v_ident);

    PERFORM pg_advisory_xact_lock(hashtext('login_rl:' || v_ident));

    DELETE FROM public.login_rate_limits
    WHERE last_attempt_at < now() - interval '7 days';

    SELECT * INTO v_dev_row
    FROM public.login_rate_limits
    WHERE bucket_key = v_bucket
    LIMIT 1;
    v_has_dev := FOUND;

    SELECT * INTO v_acct_row
    FROM public.login_rate_limits
    WHERE bucket_key = v_acct_bucket
    LIMIT 1;
    v_has_acct := FOUND;

    IF v_has_dev AND v_dev_row.locked_until IS NOT NULL AND v_dev_row.locked_until > now() THEN
        v_locked_until := v_dev_row.locked_until;
    END IF;
    IF v_has_acct AND v_acct_row.locked_until IS NOT NULL AND v_acct_row.locked_until > now() THEN
        IF v_locked_until IS NULL OR v_acct_row.locked_until > v_locked_until THEN
            v_locked_until := v_acct_row.locked_until;
        END IF;
    END IF;

    IF v_locked_until IS NOT NULL AND v_locked_until > now() THEN
        v_retry_sec := greatest(1, ceil(extract(epoch from (v_locked_until - now())))::integer);
        RETURN jsonb_build_object(
            'allowed', false,
            'is_locked', true,
            'code', 'LOGIN_RATE_LIMITED',
            'locked_until', v_locked_until,
            'retry_after_sec', v_retry_sec,
            'failed_attempts', CASE WHEN v_has_dev THEN coalesce(v_dev_row.failed_attempts, 5) ELSE 5 END,
            'remaining_attempts', 0,
            'max_attempts', 5,
            'message', 'Too many failed login attempts. Please wait before trying again.'
        );
    END IF;

    IF v_has_dev
       AND (v_dev_row.locked_until IS NULL OR v_dev_row.locked_until <= now())
       AND v_dev_row.window_started_at >= now() - interval '15 minutes'
       AND NOT (v_dev_row.locked_until IS NOT NULL AND v_dev_row.locked_until <= now()) THEN
        v_active_fails := greatest(0, least(5, coalesce(v_dev_row.failed_attempts, 0)));
    END IF;

    RETURN jsonb_build_object(
        'allowed', true,
        'is_locked', false,
        'code', 'ALLOWED',
        'locked_until', NULL,
        'retry_after_sec', 0,
        'failed_attempts', v_active_fails,
        'remaining_attempts', greatest(0, 5 - v_active_fails),
        'max_attempts', 5
    );
END;
$$;

REVOKE ALL ON FUNCTION public.check_login_rate_limit(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.check_login_rate_limit(text, text) TO anon, authenticated;

DROP FUNCTION IF EXISTS public.record_login_attempt(text, text, boolean);
CREATE OR REPLACE FUNCTION public.record_login_attempt(
    p_identifier text,
    p_device_id text DEFAULT '',
    p_success boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_ident text := lower(trim(coalesce(p_identifier, '')));
    v_device text := coalesce(nullif(left(regexp_replace(lower(trim(coalesce(p_device_id, ''))), '[^a-z0-9_-]', '', 'g'), 64), ''), 'unknown_device');
    v_bucket text;
    v_acct_bucket text;
    v_dev_row public.login_rate_limits%ROWTYPE;
    v_acct_row public.login_rate_limits%ROWTYPE;
    v_dev_fails integer := 1;
    v_dev_lockouts integer := 0;
    v_dev_win timestamptz := now();
    v_dev_locked timestamptz := NULL;
    v_acct_fails integer := 1;
    v_acct_lockouts integer := 0;
    v_acct_win timestamptz := now();
    v_acct_locked timestamptz := NULL;
    v_effective_locked timestamptz := NULL;
    v_lock_mins integer := 15;
    v_retry_sec integer := 0;
BEGIN
    IF v_ident = '' THEN
        RETURN jsonb_build_object(
            'allowed', true,
            'is_locked', false,
            'code', 'EMPTY_IDENTIFIER',
            'failed_attempts', 0,
            'remaining_attempts', 5,
            'max_attempts', 5,
            'retry_after_sec', 0
        );
    END IF;

    v_bucket := 'dev:' || md5(v_ident) || ':' || v_device;
    v_acct_bucket := 'acct:' || md5(v_ident);

    PERFORM pg_advisory_xact_lock(hashtext('login_rl:' || v_ident));

    IF coalesce(p_success, false) = true THEN
        DELETE FROM public.login_rate_limits
        WHERE bucket_key IN (v_bucket, v_acct_bucket);

        RETURN jsonb_build_object(
            'allowed', true,
            'is_locked', false,
            'code', 'COUNTERS_RESET',
            'failed_attempts', 0,
            'remaining_attempts', 5,
            'max_attempts', 5,
            'retry_after_sec', 0
        );
    END IF;

    -- 1. Update per-(identifier, device) bucket (strict 5 failures per 15 min)
    SELECT * INTO v_dev_row
    FROM public.login_rate_limits
    WHERE bucket_key = v_bucket
    FOR UPDATE;

    IF NOT FOUND THEN
        v_dev_fails := 1;
        v_dev_lockouts := 0;
        v_dev_win := now();
    ELSIF v_dev_row.locked_until IS NOT NULL AND v_dev_row.locked_until > now() THEN
        v_dev_fails := coalesce(v_dev_row.failed_attempts, 5);
        v_dev_lockouts := coalesce(v_dev_row.lockout_count, 1);
        v_dev_win := v_dev_row.window_started_at;
        v_dev_locked := v_dev_row.locked_until;
    ELSE
        v_dev_lockouts := CASE
            WHEN v_dev_row.last_attempt_at < now() - interval '24 hours' THEN 0
            ELSE coalesce(v_dev_row.lockout_count, 0)
        END;
        IF (v_dev_row.locked_until IS NOT NULL AND v_dev_row.locked_until <= now())
           OR v_dev_row.window_started_at < now() - interval '15 minutes' THEN
            v_dev_fails := 1;
            v_dev_win := now();
        ELSE
            v_dev_fails := coalesce(v_dev_row.failed_attempts, 0) + 1;
            v_dev_win := v_dev_row.window_started_at;
        END IF;

        IF v_dev_fails >= 5 THEN
            v_dev_lockouts := v_dev_lockouts + 1;
            v_lock_mins := CASE
                WHEN v_dev_lockouts >= 3 THEN 60
                WHEN v_dev_lockouts = 2 THEN 30
                ELSE 15
            END;
            v_dev_locked := now() + make_interval(mins => v_lock_mins);
        END IF;
    END IF;

    INSERT INTO public.login_rate_limits (
        bucket_key, identifier, device_key, failed_attempts, lockout_count,
        window_started_at, locked_until, last_attempt_at
    )
    VALUES (
        v_bucket, v_ident, v_device, v_dev_fails, v_dev_lockouts,
        v_dev_win, v_dev_locked, now()
    )
    ON CONFLICT (bucket_key) DO UPDATE
    SET failed_attempts = EXCLUDED.failed_attempts,
        lockout_count = EXCLUDED.lockout_count,
        window_started_at = EXCLUDED.window_started_at,
        locked_until = EXCLUDED.locked_until,
        last_attempt_at = now();

    -- 2. Account-wide rotation guard (stops bypassing 5-try cap via forged device_id)
    SELECT * INTO v_acct_row
    FROM public.login_rate_limits
    WHERE bucket_key = v_acct_bucket
    FOR UPDATE;

    IF NOT FOUND THEN
        v_acct_fails := 1;
        v_acct_lockouts := 0;
        v_acct_win := now();
    ELSIF v_acct_row.locked_until IS NOT NULL AND v_acct_row.locked_until > now() THEN
        v_acct_fails := coalesce(v_acct_row.failed_attempts, 10);
        v_acct_lockouts := coalesce(v_acct_row.lockout_count, 1);
        v_acct_win := v_acct_row.window_started_at;
        v_acct_locked := v_acct_row.locked_until;
    ELSE
        v_acct_lockouts := CASE
            WHEN v_acct_row.last_attempt_at < now() - interval '24 hours' THEN 0
            ELSE coalesce(v_acct_row.lockout_count, 0)
        END;
        IF (v_acct_row.locked_until IS NOT NULL AND v_acct_row.locked_until <= now())
           OR v_acct_row.window_started_at < now() - interval '15 minutes' THEN
            v_acct_fails := 1;
            v_acct_win := now();
        ELSE
            v_acct_fails := coalesce(v_acct_row.failed_attempts, 0) + 1;
            v_acct_win := v_acct_row.window_started_at;
        END IF;

        IF v_acct_fails >= 10 THEN
            v_acct_lockouts := v_acct_lockouts + 1;
            v_lock_mins := CASE
                WHEN v_acct_lockouts >= 3 THEN 60
                WHEN v_acct_lockouts = 2 THEN 30
                ELSE 15
            END;
            v_acct_locked := now() + make_interval(mins => v_lock_mins);
        END IF;
    END IF;

    INSERT INTO public.login_rate_limits (
        bucket_key, identifier, device_key, failed_attempts, lockout_count,
        window_started_at, locked_until, last_attempt_at
    )
    VALUES (
        v_acct_bucket, v_ident, '__acct_guard__', v_acct_fails, v_acct_lockouts,
        v_acct_win, v_acct_locked, now()
    )
    ON CONFLICT (bucket_key) DO UPDATE
    SET failed_attempts = EXCLUDED.failed_attempts,
        lockout_count = EXCLUDED.lockout_count,
        window_started_at = EXCLUDED.window_started_at,
        locked_until = EXCLUDED.locked_until,
        last_attempt_at = now();

    v_effective_locked := v_dev_locked;
    IF v_acct_locked IS NOT NULL AND (v_effective_locked IS NULL OR v_acct_locked > v_effective_locked) THEN
        v_effective_locked := v_acct_locked;
    END IF;

    IF v_effective_locked IS NOT NULL AND v_effective_locked > now() THEN
        v_retry_sec := greatest(1, ceil(extract(epoch from (v_effective_locked - now())))::integer);
        RETURN jsonb_build_object(
            'allowed', false,
            'is_locked', true,
            'code', 'LOGIN_RATE_LIMITED',
            'locked_until', v_effective_locked,
            'retry_after_sec', v_retry_sec,
            'failed_attempts', v_dev_fails,
            'remaining_attempts', 0,
            'max_attempts', 5,
            'lockout_count', greatest(v_dev_lockouts, v_acct_lockouts),
            'message', 'Too many failed login attempts. Account login temporarily locked.'
        );
    END IF;

    RETURN jsonb_build_object(
        'allowed', true,
        'is_locked', false,
        'code', 'FAILED_RECORDED',
        'locked_until', NULL,
        'retry_after_sec', 0,
        'failed_attempts', v_dev_fails,
        'remaining_attempts', greatest(0, 5 - v_dev_fails),
        'max_attempts', 5
    );
END;
$$;

REVOKE ALL ON FUNCTION public.record_login_attempt(text, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_login_attempt(text, text, boolean) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 16. Razorpay Subscription Payments Ledger & Atomic Webhook Activation RPCs
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.subscription_payments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hotel_id text NOT NULL,
    plan_type text NOT NULL CHECK (plan_type IN ('monthly', 'yearly')),
    expected_amount_paise integer NOT NULL CHECK (expected_amount_paise > 0),
    paid_amount_paise integer NULL,
    currency text NOT NULL DEFAULT 'INR',
    razorpay_payment_link_id text UNIQUE NOT NULL,
    razorpay_payment_id text UNIQUE NULL,
    short_url text NOT NULL,
    expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'created' CHECK (
        status IN (
            'created',
            'paid',
            'expired',
            'cancelled',
            'failed',
            'amount_mismatch',
            'manual_review_suspended'
        )
    ),
    notes_meta jsonb NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    paid_at timestamptz NULL
);

CREATE INDEX IF NOT EXISTS idx_subscription_payments_active_lookup
    ON public.subscription_payments (lower(hotel_id), plan_type, status, expires_at DESC);

ALTER TABLE public.subscription_payments ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.subscription_payments FROM PUBLIC, anon, authenticated;
GRANT SELECT ON public.subscription_payments TO authenticated;

DROP POLICY IF EXISTS "Founder read subscription_payments" ON public.subscription_payments;
CREATE POLICY "Founder read subscription_payments"
    ON public.subscription_payments
    FOR SELECT
    TO authenticated
    USING (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder');

DROP FUNCTION IF EXISTS public.activate_subscription_from_razorpay_webhook(text, text, integer);
DROP FUNCTION IF EXISTS public.activate_subscription_from_razorpay_webhook(text, text, integer, text);
DROP FUNCTION IF EXISTS public.activate_subscription_from_razorpay_webhook(text, text, integer, text, text);
CREATE OR REPLACE FUNCTION public.activate_subscription_from_razorpay_webhook(
    p_razorpay_payment_link_id text,
    p_razorpay_payment_id text,
    p_paid_amount_paise integer,
    p_currency text DEFAULT 'INR',
    p_notes_hotel_id text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_link_id text := trim(coalesce(p_razorpay_payment_link_id, ''));
    v_payment_id text := NULLIF(trim(coalesce(p_razorpay_payment_id, '')), '');
    v_currency text := upper(trim(coalesce(p_currency, '')));
    v_notes_hotel text := NULLIF(trim(coalesce(p_notes_hotel_id, '')), '');
    v_payment public.subscription_payments%ROWTYPE;
    v_sub public.subscriptions%ROWTYPE;
    v_new_period_end timestamptz;
BEGIN
    IF v_link_id = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'PAYMENT_RECORD_NOT_FOUND',
            'message', 'Missing Razorpay payment link ID.'
        );
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext('rzp_pay_' || v_link_id));

    SELECT sp.*
    INTO v_payment
    FROM public.subscription_payments sp
    WHERE sp.razorpay_payment_link_id = v_link_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'PAYMENT_RECORD_NOT_FOUND',
            'message', 'Matching subscription payment ledger row not found.'
        );
    END IF;

    IF v_payment.status = 'paid' THEN
        RETURN jsonb_build_object(
            'success', true,
            'code', 'ALREADY_PROCESSED',
            'hotel_id', v_payment.hotel_id,
            'plan_type', v_payment.plan_type
        );
    END IF;

    IF v_notes_hotel IS NOT NULL AND lower(v_notes_hotel) <> lower(v_payment.hotel_id) THEN
        UPDATE public.subscription_payments
        SET status = 'amount_mismatch',
            paid_amount_paise = p_paid_amount_paise,
            razorpay_payment_id = coalesce(v_payment_id, razorpay_payment_id)
        WHERE id = v_payment.id;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'TENANT_MISMATCH',
            'message', 'Payment notes hotel_id does not match ledger hotel_id.'
        );
    END IF;

    IF v_currency <> 'INR' OR coalesce(p_paid_amount_paise, 0) < v_payment.expected_amount_paise THEN
        UPDATE public.subscription_payments
        SET status = 'amount_mismatch',
            paid_amount_paise = p_paid_amount_paise,
            razorpay_payment_id = coalesce(v_payment_id, razorpay_payment_id)
        WHERE id = v_payment.id;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'AMOUNT_MISMATCH',
            'expected_amount_paise', v_payment.expected_amount_paise,
            'paid_amount_paise', p_paid_amount_paise,
            'currency', v_currency
        );
    END IF;

    SELECT s.*
    INTO v_sub
    FROM public.subscriptions s
    WHERE lower(s.id) = lower(v_payment.hotel_id)
    FOR UPDATE;

    IF NOT FOUND OR lower(coalesce(v_sub.status, '')) = 'suspended' THEN
        UPDATE public.subscription_payments
        SET status = 'manual_review_suspended',
            paid_amount_paise = p_paid_amount_paise,
            razorpay_payment_id = coalesce(v_payment_id, razorpay_payment_id),
            paid_at = now()
        WHERE id = v_payment.id;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'ACCOUNT_SUSPENDED_MANUAL_REVIEW',
            'hotel_id', v_payment.hotel_id,
            'message', 'Account is suspended or missing; payment logged for manual review.'
        );
    END IF;

    UPDATE public.subscription_payments
    SET status = 'paid',
        paid_amount_paise = p_paid_amount_paise,
        razorpay_payment_id = coalesce(v_payment_id, razorpay_payment_id),
        paid_at = now()
    WHERE id = v_payment.id;

    PERFORM set_config('app.restroflow_rpc', '1', true);

    v_new_period_end := greatest(coalesce(v_sub.current_period_end, now()), now())
        + CASE
            WHEN v_payment.plan_type = 'yearly' THEN interval '365 days'
            ELSE interval '30 days'
        END;

    UPDATE public.subscriptions
    SET status = 'active',
        current_period_start = now(),
        current_period_end = v_new_period_end
    WHERE id = v_sub.id;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'SUBSCRIPTION_ACTIVATED',
        'hotel_id', v_sub.id,
        'plan_type', v_payment.plan_type,
        'current_period_end', v_new_period_end
    );
END;
$$;

REVOKE ALL ON FUNCTION public.activate_subscription_from_razorpay_webhook(text, text, integer, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.activate_subscription_from_razorpay_webhook(text, text, integer, text, text) TO service_role;

DROP FUNCTION IF EXISTS public.mark_razorpay_payment_link_status(text, text);
CREATE OR REPLACE FUNCTION public.mark_razorpay_payment_link_status(
    p_razorpay_payment_link_id text,
    p_target_status text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_link_id text := trim(coalesce(p_razorpay_payment_link_id, ''));
    v_target text := lower(trim(coalesce(p_target_status, '')));
    v_updated_id uuid;
BEGIN
    IF v_link_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'PAYMENT_RECORD_NOT_FOUND');
    END IF;

    IF v_target NOT IN ('expired', 'cancelled', 'failed') THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_STATUS');
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext('rzp_pay_' || v_link_id));

    UPDATE public.subscription_payments
    SET status = v_target
    WHERE razorpay_payment_link_id = v_link_id
      AND status = 'created'
    RETURNING id INTO v_updated_id;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', true,
            'code', 'NO_TRANSITION',
            'message', 'Link not in created state or not found (paid rows preserved).'
        );
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'STATUS_UPDATED',
        'id', v_updated_id,
        'status', v_target
    );
END;
$$;

REVOKE ALL ON FUNCTION public.mark_razorpay_payment_link_status(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.mark_razorpay_payment_link_status(text, text) TO service_role;

-- =====================================================================
-- 18. DAILY SALES SUMMARY (1-ROW-PER-DAY RACE-SAFE ANALYTICS LEDGER)
-- =====================================================================

create table if not exists public.daily_sales_summary (
    hotel_id text not null, -- ALWAYS normalized as lower(trim(email))
    business_date date not null,
    total_bills integer not null default 0,
    total_dishes integer not null default 0,
    gross_subtotal numeric(12,2) not null default 0,
    discount_amount numeric(12,2) not null default 0,
    tax_amount numeric(12,2) not null default 0,
    net_revenue numeric(12,2) not null default 0,
    cash_total numeric(12,2) not null default 0,
    upi_total numeric(12,2) not null default 0,
    card_total numeric(12,2) not null default 0,
    table_revenue numeric(12,2) not null default 0,
    room_revenue numeric(12,2) not null default 0,
    table_bills integer not null default 0,
    room_bills integer not null default 0,
    arcade_discounted_bills integer not null default 0,
    arcade_attributed_revenue numeric(12,2) not null default 0,
    dish_breakdown jsonb not null default '{}'::jsonb,
    hourly_buckets jsonb not null default '{}'::jsonb,
    processed_settlement_ids text[] not null default '{}'::text[],
    updated_at timestamptz not null default now(),
    primary key (hotel_id, business_date)
);

create index if not exists idx_daily_sales_summary_hotel_date_desc
    on public.daily_sales_summary (hotel_id, business_date desc);

alter table public.daily_sales_summary enable row level security;

revoke all on table public.daily_sales_summary from public, anon, authenticated;
grant select on table public.daily_sales_summary to authenticated;
grant all on table public.daily_sales_summary to service_role;

drop policy if exists "Owner or founder select daily_sales_summary" on public.daily_sales_summary;
create policy "Owner or founder select daily_sales_summary"
    on public.daily_sales_summary
    for select
    to authenticated
    using (
        hotel_id = lower(trim(coalesce(auth.jwt() ->> 'email', '')))
        OR coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
    );

drop function if exists public.record_daily_sales_settlement(text, date, text, text, text, numeric, numeric, numeric, numeric, text, jsonb);
create or replace function public.record_daily_sales_settlement(
    p_hotel_id text,
    p_business_date date,
    p_settlement_id text,
    p_service_type text,
    p_payment_mode text,
    p_subtotal numeric,
    p_discount_amount numeric,
    p_tax_amount numeric,
    p_grand_total numeric,
    p_hour_bucket text,
    p_items jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
    v_caller_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_is_founder boolean := coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder';
    v_hotel_id text := lower(trim(coalesce(p_hotel_id, '')));
    v_settlement_id text := trim(coalesce(p_settlement_id, ''));
    v_service_type text;
    v_payment_mode text;
    v_hour_bucket text;
    v_subtotal numeric(12,2);
    v_discount_amount numeric(12,2);
    v_tax_amount numeric(12,2);
    v_grand_total numeric(12,2);
    v_row public.daily_sales_summary%rowtype;
    v_dish_breakdown jsonb;
    v_hourly_buckets jsonb;
    v_item jsonb;
    v_dish_name text;
    v_dish_key text;
    v_item_qty integer;
    v_unit_price numeric(12,2);
    v_item_rev numeric(12,2);
    v_item_cat text;
    v_item_size text;
    v_prev_dish jsonb;
    v_prev_sizes jsonb;
    v_new_sizes jsonb;
    v_total_dishes_added integer := 0;
    v_ids text[];
    v_ids_len integer;
begin
    if auth.uid() IS NULL
       OR v_hotel_id = ''
       OR (NOT v_is_founder AND (v_caller_email = '' OR v_hotel_id <> v_caller_email)) then
        return jsonb_build_object('success', false, 'code', 'UNAUTHORIZED');
    end if;

    if v_settlement_id = '' OR p_business_date IS NULL then
        return jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'business_date and settlement_id are required.'
        );
    end if;

    v_service_type := CASE
        WHEN upper(trim(coalesce(p_service_type, ''))) = 'ROOM' THEN 'ROOM'
        ELSE 'TABLE'
    END;

    v_payment_mode := CASE
        WHEN upper(trim(coalesce(p_payment_mode, ''))) IN ('CASH', 'UPI', 'CARD')
            THEN upper(trim(p_payment_mode))
        ELSE 'CASH'
    END;

    v_hour_bucket := CASE
        WHEN lower(trim(coalesce(p_hour_bucket, ''))) IN ('morning', 'lunch', 'evening', 'dinner', 'late')
            THEN lower(trim(p_hour_bucket))
        ELSE 'dinner'
    END;

    v_subtotal := greatest(0::numeric, coalesce(p_subtotal, 0))::numeric(12,2);
    v_discount_amount := greatest(0::numeric, coalesce(p_discount_amount, 0))::numeric(12,2);
    v_tax_amount := greatest(0::numeric, coalesce(p_tax_amount, 0))::numeric(12,2);
    v_grand_total := greatest(0::numeric, coalesce(p_grand_total, 0))::numeric(12,2);

    insert into public.daily_sales_summary (hotel_id, business_date)
    values (v_hotel_id, p_business_date)
    on conflict (hotel_id, business_date) do nothing;

    select *
    into v_row
    from public.daily_sales_summary
    where hotel_id = v_hotel_id
      and business_date = p_business_date
    for update;

    if v_settlement_id = ANY(coalesce(v_row.processed_settlement_ids, '{}'::text[])) then
        return jsonb_build_object('success', true, 'deduplicated', true);
    end if;

    v_dish_breakdown := coalesce(v_row.dish_breakdown, '{}'::jsonb);

    if p_items IS NOT NULL AND jsonb_typeof(p_items) = 'array' then
        for v_item in
            select value
            from jsonb_array_elements(p_items)
        loop
            if v_item IS NULL OR jsonb_typeof(v_item) <> 'object' then
                continue;
            end if;

            v_dish_name := trim(coalesce(v_item ->> 'n', v_item ->> 'name', ''));
            v_item_qty := CASE
                WHEN trim(coalesce(v_item ->> 'q', v_item ->> 'qty', '')) ~ '^\d+$'
                    THEN trim(coalesce(v_item ->> 'q', v_item ->> 'qty'))::integer
                ELSE 0
            END;

            if v_dish_name = '' OR v_item_qty <= 0 then
                continue;
            end if;

            v_dish_key := lower(v_dish_name);
            v_unit_price := CASE
                WHEN trim(coalesce(v_item ->> 'p', v_item ->> 'price', '')) ~ '^\d+(\.\d+)?$'
                    THEN greatest(0::numeric, trim(coalesce(v_item ->> 'p', v_item ->> 'price'))::numeric)::numeric(12,2)
                ELSE 0::numeric(12,2)
            END;
            v_item_rev := round((v_unit_price * v_item_qty)::numeric, 2)::numeric(12,2);
            v_item_cat := coalesce(nullif(trim(coalesce(v_item ->> 'c', v_item ->> 'category', '')), ''), 'Other');
            v_item_size := upper(trim(coalesce(v_item ->> 's', v_item ->> 'size', 'M')));
            if v_item_size NOT IN ('S', 'M', 'L') then
                v_item_size := 'M';
            end if;

            v_prev_dish := coalesce(v_dish_breakdown -> v_dish_key, '{}'::jsonb);
            v_prev_sizes := coalesce(v_prev_dish -> 'sizes', '{"S":0,"M":0,"L":0}'::jsonb);
            v_new_sizes := jsonb_build_object(
                'S', CASE WHEN coalesce(v_prev_sizes ->> 'S', '0') ~ '^\d+$' THEN (v_prev_sizes ->> 'S')::integer ELSE 0 END,
                'M', CASE WHEN coalesce(v_prev_sizes ->> 'M', '0') ~ '^\d+$' THEN (v_prev_sizes ->> 'M')::integer ELSE 0 END,
                'L', CASE WHEN coalesce(v_prev_sizes ->> 'L', '0') ~ '^\d+$' THEN (v_prev_sizes ->> 'L')::integer ELSE 0 END
            );
            v_new_sizes := jsonb_set(
                v_new_sizes,
                ARRAY[v_item_size],
                to_jsonb(coalesce((v_new_sizes ->> v_item_size)::integer, 0) + v_item_qty),
                true
            );

            v_dish_breakdown := jsonb_set(
                v_dish_breakdown,
                ARRAY[v_dish_key],
                jsonb_build_object(
                    'name', v_dish_name,
                    'q', CASE WHEN coalesce(v_prev_dish ->> 'q', '0') ~ '^\d+$' THEN (v_prev_dish ->> 'q')::integer ELSE 0 END + v_item_qty,
                    'r', round(
                        (CASE WHEN coalesce(v_prev_dish ->> 'r', '0') ~ '^\d+(\.\d+)?$' THEN (v_prev_dish ->> 'r')::numeric ELSE 0::numeric END)
                        + v_item_rev,
                        2
                    ),
                    'c', v_item_cat,
                    'sizes', v_new_sizes
                ),
                true
            );

            v_total_dishes_added := v_total_dishes_added + v_item_qty;
        end loop;
    end if;

    v_hourly_buckets := jsonb_build_object(
        'morning', CASE WHEN coalesce(v_row.hourly_buckets ->> 'morning', '0') ~ '^\d+$' THEN (v_row.hourly_buckets ->> 'morning')::integer ELSE 0 END,
        'lunch',   CASE WHEN coalesce(v_row.hourly_buckets ->> 'lunch',   '0') ~ '^\d+$' THEN (v_row.hourly_buckets ->> 'lunch')::integer   ELSE 0 END,
        'evening', CASE WHEN coalesce(v_row.hourly_buckets ->> 'evening', '0') ~ '^\d+$' THEN (v_row.hourly_buckets ->> 'evening')::integer ELSE 0 END,
        'dinner',  CASE WHEN coalesce(v_row.hourly_buckets ->> 'dinner',  '0') ~ '^\d+$' THEN (v_row.hourly_buckets ->> 'dinner')::integer  ELSE 0 END,
        'late',    CASE WHEN coalesce(v_row.hourly_buckets ->> 'late',    '0') ~ '^\d+$' THEN (v_row.hourly_buckets ->> 'late')::integer    ELSE 0 END
    );
    v_hourly_buckets := jsonb_set(
        v_hourly_buckets,
        ARRAY[v_hour_bucket],
        to_jsonb(coalesce((v_hourly_buckets ->> v_hour_bucket)::integer, 0) + 1),
        true
    );

    v_ids := array_append(coalesce(v_row.processed_settlement_ids, '{}'::text[]), v_settlement_id);
    v_ids_len := coalesce(array_length(v_ids, 1), 0);
    if v_ids_len > 1000 then
        v_ids := v_ids[(v_ids_len - 999):v_ids_len];
    end if;

    update public.daily_sales_summary
    set total_bills = total_bills + 1,
        total_dishes = total_dishes + v_total_dishes_added,
        gross_subtotal = gross_subtotal + v_subtotal,
        discount_amount = discount_amount + v_discount_amount,
        tax_amount = tax_amount + v_tax_amount,
        net_revenue = net_revenue + v_grand_total,
        cash_total = cash_total + CASE WHEN v_payment_mode = 'CASH' THEN v_grand_total ELSE 0::numeric END,
        upi_total = upi_total + CASE WHEN v_payment_mode = 'UPI' THEN v_grand_total ELSE 0::numeric END,
        card_total = card_total + CASE WHEN v_payment_mode = 'CARD' THEN v_grand_total ELSE 0::numeric END,
        table_revenue = table_revenue + CASE WHEN v_service_type = 'TABLE' THEN v_grand_total ELSE 0::numeric END,
        room_revenue = room_revenue + CASE WHEN v_service_type = 'ROOM' THEN v_grand_total ELSE 0::numeric END,
        table_bills = table_bills + CASE WHEN v_service_type = 'TABLE' THEN 1 ELSE 0 END,
        room_bills = room_bills + CASE WHEN v_service_type = 'ROOM' THEN 1 ELSE 0 END,
        arcade_discounted_bills = arcade_discounted_bills + CASE WHEN v_discount_amount > 0 THEN 1 ELSE 0 END,
        arcade_attributed_revenue = arcade_attributed_revenue + CASE WHEN v_discount_amount > 0 THEN v_grand_total ELSE 0::numeric END,
        dish_breakdown = v_dish_breakdown,
        hourly_buckets = v_hourly_buckets,
        processed_settlement_ids = v_ids,
        updated_at = now()
    where hotel_id = v_hotel_id
      and business_date = p_business_date;

    return jsonb_build_object(
        'success', true,
        'deduplicated', false,
        'business_date', p_business_date,
        'total_bills', v_row.total_bills + 1,
        'net_revenue', v_row.net_revenue + v_grand_total
    );
end;
$$;

revoke all on function public.record_daily_sales_settlement(text, date, text, text, text, numeric, numeric, numeric, numeric, text, jsonb) from public, anon, authenticated;
grant execute on function public.record_daily_sales_settlement(text, date, text, text, text, numeric, numeric, numeric, numeric, text, jsonb) to authenticated, service_role;

-- =====================================================================
-- 19. COMPLETE OWNER ACCOUNT & DATA DELETION RPC
-- =====================================================================

drop function if exists public.delete_owner_account_completely();
create or replace function public.delete_owner_account_completely()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
    v_user_id uuid := auth.uid();
    v_email text := lower(trim(coalesce(auth.jwt() ->> 'email', '')));
    v_escaped_prefix text := '';
begin
    if v_user_id IS NULL OR v_email = '' then
        return jsonb_build_object(
            'success', false,
            'code', 'UNAUTHORIZED',
            'message', 'Authenticated owner session required.'
        );
    end if;

    if coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder' then
        return jsonb_build_object(
            'success', false,
            'code', 'FOUNDER_PROTECTED',
            'message', 'Founder master account cannot be self-deleted from this panel.'
        );
    end if;

    perform set_config('app.restroflow_rpc', '1', true);

    v_escaped_prefix := replace(replace(replace(v_email, '\', '\\'), '%', '\%'), '_', '\_') || '\_%';

    delete from public.order_items
    where order_id in (
        select id
        from public.active_orders
        where lower(trim(hotel_id)) = v_email
    );

    delete from public.active_orders
    where lower(trim(hotel_id)) = v_email;

    delete from public.table_sessions
    where lower(table_id) like v_escaped_prefix escape '\'
       or left(lower(table_id), length(v_email) + 1) = v_email || '_'
       or user_id = v_user_id;

    delete from public.room_access_pins
    where lower(trim(hotel_id)) = v_email;

    delete from public.table_qr_tokens
    where lower(trim(hotel_id)) = v_email;

    if to_regclass('public.blocked_order_devices') IS NOT NULL then
        delete from public.blocked_order_devices
        where lower(trim(hotel_id)) = v_email;
    end if;

    if to_regclass('public.arcade_game_runs') IS NOT NULL then
        delete from public.arcade_game_runs
        where lower(trim(hotel_id)) = v_email;
    end if;

    if to_regclass('public.daily_sales_summary') IS NOT NULL then
        delete from public.daily_sales_summary
        where lower(trim(hotel_id)) = v_email;
    end if;

    if to_regclass('public.subscription_payments') IS NOT NULL then
        update public.subscription_payments
        set hotel_id = 'deleted_' || substr(md5(v_email), 1, 12),
            notes_meta = case
                when notes_meta is null then null
                else jsonb_build_object('anonymized', true)
            end
        where lower(trim(hotel_id)) = v_email;
    end if;

    if to_regclass('public.login_rate_limits') IS NOT NULL then
        delete from public.login_rate_limits
        where lower(trim(identifier)) = v_email;
    end if;

    if to_regclass('public.dish_sales_analytics') IS NOT NULL then
        delete from public.dish_sales_analytics
        where hotel_id = v_user_id;
    end if;

    delete from public.subscriptions
    where lower(trim(id)) = v_email;

    delete from public.hotel_config
    where lower(trim(id)) = v_email
       or user_id = v_user_id;

    if to_regclass('public.users') IS NOT NULL then
        delete from public.users
        where id = v_user_id;
    end if;

    delete from auth.users
    where id = v_user_id;

    return jsonb_build_object(
        'success', true,
        'deleted_email', v_email
    );
end;
$$;

revoke all on function public.delete_owner_account_completely() from public, anon, authenticated;
grant execute on function public.delete_owner_account_completely() to authenticated, service_role;

-- Reload PostgREST schema cache immediately so REST & RPC calls resolve without delay
NOTIFY pgrst, 'reload schema';
