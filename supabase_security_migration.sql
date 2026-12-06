-- ============================================================================
-- RestroFlow Locked Security Model: Supabase SQL Migration (Phase 1)
-- Run this script in your Supabase Dashboard -> SQL Editor
-- Idempotent: Safe to re-run without destroying existing data.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. Extend existing table_sessions with 6 security & host-lock columns
-- ----------------------------------------------------------------------------
ALTER TABLE public.table_sessions
    ADD COLUMN IF NOT EXISTS host_device_id text NULL,
    ADD COLUMN IF NOT EXISTS session_mode text NOT NULL DEFAULT 'IDLE',
    ADD COLUMN IF NOT EXISTS pending_device_id text NULL,
    ADD COLUMN IF NOT EXISTS pending_expires_at timestamptz NULL,
    ADD COLUMN IF NOT EXISTS host_verified_at timestamptz NULL,
    ADD COLUMN IF NOT EXISTS is_room_checked_in boolean NOT NULL DEFAULT false;

-- Enforce allowed session_mode values cleanly
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'table_sessions_session_mode_check'
          AND conrelid = 'public.table_sessions'::regclass
    ) THEN
        ALTER TABLE public.table_sessions
            ADD CONSTRAINT table_sessions_session_mode_check
            CHECK (session_mode IN ('IDLE', 'WAITING_APPROVAL', 'HOST_LOCKED', 'ROOM_CHECKED_IN'));
    END IF;
END $$;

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

DROP POLICY IF EXISTS "Owner manage own blocked_order_devices" ON public.blocked_order_devices;

CREATE POLICY "Owner manage own blocked_order_devices"
    ON public.blocked_order_devices
    FOR ALL
    TO authenticated
    USING (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')))
    WITH CHECK (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')));

-- ----------------------------------------------------------------------------
-- 4. Server-Side RPC #1: submit_table_first_order
--    - Checks blocked_order_devices
--    - Race-condition guard using pg_advisory_xact_lock + WAITING_APPROVAL check
--    - Inserts active_orders (status = 'WAITING_APPROVAL') + order_items
--    - Updates table_sessions with pending_device_id + pending_expires_at
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.submit_table_first_order(
    p_table_id text,
    p_hotel_id text,
    p_order_table_id text,
    p_device_id text,
    p_dish_name text,
    p_size text,
    p_qty integer DEFAULT 1,
    p_unit_price numeric DEFAULT 0,
    p_timeout_sec integer DEFAULT 90
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_session_id text := trim(coalesce(p_table_id, ''));
    v_clean_hotel_id text := trim(coalesce(p_hotel_id, ''));
    v_clean_order_table text := trim(coalesce(p_order_table_id, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_qty integer := greatest(1, least(50, coalesce(p_qty, 1)));
    v_timeout integer := greatest(60, least(120, coalesce(p_timeout_sec, 90)));
    v_expires_at timestamptz := now() + make_interval(secs => v_timeout);
    v_block record;
    v_session record;
    v_order_id uuid;
    v_resolved_price numeric := greatest(0, coalesce(p_unit_price, 0));
    v_hotel_prefix text;
    v_session_suffix text;
BEGIN
    IF v_clean_session_id = '' OR v_clean_hotel_id = '' OR v_clean_device_id = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Missing required order parameters.'
        );
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel_id), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_session_id) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TENANT_SCOPE',
            'message', 'Table session does not belong to the specified hotel.'
        );
    END IF;

    v_session_suffix := substring(v_clean_session_id from length(v_clean_hotel_id) + 2);
    IF v_clean_order_table = '' THEN
        v_clean_order_table := v_session_suffix;
    ELSIF lower(replace(v_clean_order_table, '-', '_')) <> lower(replace(v_session_suffix, '-', '_')) THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_SCOPE',
            'message', 'Order table identifier does not match the active session.'
        );
    END IF;

    -- Serialize concurrent requests targeting the same table
    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_session_id)));
    PERFORM set_config('app.restroflow_rpc', '1', true);

    -- 1. Check spam-guard blocklist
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
            'message', 'Ordering from this device is temporarily blocked. Please speak with staff.'
        );
    END IF;

    -- 2. Inspect existing table_sessions state
    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF FOUND THEN
        v_clean_session_id := v_session.table_id;

        IF v_session.host_device_id IS NOT NULL THEN
            IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
                RETURN jsonb_build_object(
                    'success', false,
                    'code', 'TABLE_ADMIN_LOCKED',
                    'message', 'Ordering is paused for this table. Please ask staff.'
                );
            ELSIF v_session.host_device_id = v_clean_device_id THEN
                RETURN jsonb_build_object(
                    'success', false,
                    'code', 'ALREADY_HOST',
                    'message', 'You are already the Verified Table Host.'
                );
            ELSE
                RETURN jsonb_build_object(
                    'success', false,
                    'code', 'HOST_ALREADY_ACTIVE',
                    'host_device_id', v_session.host_device_id,
                    'message', 'Host Active — ask table host to order'
                );
            END IF;
        END IF;

        IF v_session.session_mode = 'WAITING_APPROVAL'
           AND v_session.pending_expires_at IS NOT NULL
           AND v_session.pending_expires_at > now() THEN
            RETURN jsonb_build_object(
                'success', false,
                'code', 'ALREADY_WAITING_APPROVAL',
                'pending_device_id', v_session.pending_device_id,
                'pending_expires_at', v_session.pending_expires_at,
                'message', 'Someone at your table just sent the first order — waiting for approval'
            );
        END IF;

        -- Clean up any stale/expired WAITING_APPROVAL orders for this table before creating a new one
        UPDATE public.active_orders
        SET status = 'CANCELLED'
        WHERE lower(hotel_id) = lower(v_clean_hotel_id)
          AND status = 'WAITING_APPROVAL'
          AND (
              lower(table_id) = lower(v_clean_order_table)
              OR lower(table_id) = lower(v_clean_session_id)
          );
    END IF;

    -- Authoritative server-side price lookup from hotel_config.menu_data when available
    BEGIN
        SELECT COALESCE(
            NULLIF((elem ->> lower(v_clean_size))::numeric, 0),
            NULLIF((elem ->> 'm')::numeric, 0),
            NULLIF((elem ->> 's')::numeric, 0),
            NULLIF((elem ->> 'l')::numeric, 0),
            v_resolved_price
        )
        INTO v_resolved_price
        FROM public.hotel_config hc,
             jsonb_array_elements(
                 CASE WHEN jsonb_typeof(NULLIF(hc.menu_data::text, '')::jsonb) = 'array' THEN NULLIF(hc.menu_data::text, '')::jsonb ELSE '[]'::jsonb END
             ) AS cat,
             jsonb_array_elements(
                 CASE WHEN jsonb_typeof(cat -> 'items') = 'array' THEN cat -> 'items' ELSE '[]'::jsonb END
             ) AS elem
        WHERE lower(hc.id) = lower(v_clean_hotel_id)
          AND lower(trim(coalesce(elem ->> 'name', ''))) = lower(v_clean_dish)
        LIMIT 1;
    EXCEPTION WHEN OTHERS THEN
        v_resolved_price := greatest(0, coalesce(p_unit_price, 0));
    END;

    v_resolved_price := greatest(0, coalesce(v_resolved_price, 0));

    -- 3. Insert active_orders row in WAITING_APPROVAL state (invisible to KDS)
    INSERT INTO public.active_orders (hotel_id, table_id, status)
    VALUES (v_clean_hotel_id, v_clean_order_table, 'WAITING_APPROVAL')
    RETURNING id INTO v_order_id;

    -- 4. Insert order_items row
    INSERT INTO public.order_items (order_id, dish_name, size, qty, unit_price)
    VALUES (v_order_id, v_clean_dish, v_clean_size, v_qty, v_resolved_price);

    -- 5. Upsert table_sessions with WAITING_APPROVAL window
    INSERT INTO public.table_sessions (
        table_id,
        live_bill,
        discount_claimed,
        waiter_bell,
        payment_status,
        session_mode,
        pending_device_id,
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
        v_expires_at
    )
    ON CONFLICT (table_id) DO UPDATE
    SET session_mode = 'WAITING_APPROVAL',
        pending_device_id = EXCLUDED.pending_device_id,
        pending_expires_at = EXCLUDED.pending_expires_at;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'WAITING_APPROVAL',
        'order_id', v_order_id,
        'table_id', v_clean_session_id,
        'pending_device_id', v_clean_device_id,
        'pending_expires_at', v_expires_at
    );
END;
$$;

REVOKE ALL ON FUNCTION public.submit_table_first_order(text, text, text, text, text, text, integer, numeric, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.submit_table_first_order(text, text, text, text, text, text, integer, numeric, integer) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 5. Server-Side RPC #2: verify_room_pin_and_claim_host
--    - Validates entered 4-digit PIN against private room_access_pins
--    - Locks out for 5 minutes after 5 incorrect tries
--    - On match, resets failed_attempts and locks host_device_id + HOST_LOCKED
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.verify_room_pin_and_claim_host(
    p_table_id text,
    p_entered_pin text,
    p_device_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_table_id text := trim(coalesce(p_table_id, ''));
    v_pin_input text := trim(coalesce(p_entered_pin, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_session record;
    v_pin_row record;
    v_block record;
    v_next_attempts integer;
    v_lock_until timestamptz;
BEGIN
    IF v_clean_table_id = '' OR v_clean_device_id = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_INPUT',
            'message', 'Missing room or device identifier.'
        );
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_table_id)));
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_table_id)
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

    -- Check 5-minute PIN lockout
    IF v_pin_row.locked_until IS NOT NULL AND v_pin_row.locked_until > now() THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'PIN_LOCKED',
            'locked_until', v_pin_row.locked_until,
            'message', 'Too many wrong attempts, try in 5 mins'
        );
    END IF;

    -- Verify 4-digit PIN
    IF v_pin_input !~ '^\d{4}$' OR v_pin_input <> trim(v_pin_row.pin_last4) THEN
        IF v_pin_row.locked_until IS NOT NULL AND v_pin_row.locked_until <= now() THEN
            v_next_attempts := 1;
        ELSE
            v_next_attempts := coalesce(v_pin_row.failed_attempts, 0) + 1;
        END IF;

        IF v_next_attempts >= 5 THEN
            v_lock_until := now() + interval '5 minutes';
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
                'message', 'Too many wrong attempts, try in 5 mins'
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

    -- PIN matched: reset failed attempts & claim host lock on table_sessions
    UPDATE public.room_access_pins
    SET failed_attempts = 0,
        locked_until = NULL,
        updated_at = now()
    WHERE table_id = v_pin_row.table_id;

    UPDATE public.table_sessions
    SET host_device_id = v_clean_device_id,
        session_mode = 'HOST_LOCKED',
        host_verified_at = now()
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'ROOM_UNLOCKED',
        'table_id', v_session.table_id,
        'host_device_id', v_clean_device_id,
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
CREATE OR REPLACE FUNCTION public.approve_pending_first_order(
    p_order_id uuid,
    p_table_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_table_id text := trim(coalesce(p_table_id, ''));
    v_caller_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
    v_order record;
    v_session record;
    v_item record;
    v_bill jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_found_in_bill boolean;
    v_unit_price numeric;
    v_idx integer;
    v_host_id text;
BEGIN
    IF auth.role() <> 'authenticated' OR v_caller_email = '' THEN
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

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_table_id)));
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

    IF lower(coalesce(v_order.hotel_id, '')) <> v_caller_email THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'FORBIDDEN',
            'message', 'You do not have permission to approve this order.'
        );
    END IF;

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
    WHERE lower(table_id) = lower(v_clean_table_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        SELECT *
        INTO v_session
        FROM public.table_sessions
        WHERE lower(table_id) = lower(v_order.hotel_id || '_' || v_order.table_id)
        FOR UPDATE;
    END IF;

    IF NOT FOUND OR v_session.session_mode <> 'WAITING_APPROVAL' THEN
        UPDATE public.active_orders SET status = 'CANCELLED' WHERE id = p_order_id;
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_WAITING',
            'message', 'Table session is no longer waiting for approval.'
        );
    END IF;

    IF v_session.pending_expires_at IS NULL OR v_session.pending_expires_at <= now() THEN
        UPDATE public.active_orders
        SET status = 'CANCELLED'
        WHERE id = p_order_id;

        UPDATE public.table_sessions
        SET session_mode = 'IDLE',
            pending_device_id = NULL,
            pending_expires_at = NULL
        WHERE table_id = v_session.table_id;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'EXPIRED',
            'message', '⚠️ Request already expired.'
        );
    END IF;

    -- 1. Promote active_orders -> PENDING (fires KDS Realtime + Siren)
    UPDATE public.active_orders
    SET status = 'PENDING'
    WHERE id = p_order_id;

    -- 2. Merge order_items into table_sessions.live_bill
    v_bill := CASE
        WHEN jsonb_typeof(v_session.live_bill::jsonb) = 'array' THEN v_session.live_bill::jsonb
        ELSE '[]'::jsonb
    END;

    FOR v_item IN
        SELECT dish_name, size, qty, unit_price
        FROM public.order_items
        WHERE order_id = p_order_id
    LOOP
        v_unit_price := NULL;

        BEGIN
            SELECT COALESCE(
                NULLIF((menu_item ->> lower(coalesce(v_item.size, 'M')))::numeric, 0),
                NULLIF((menu_item ->> 'm')::numeric, 0),
                NULLIF((menu_item ->> 's')::numeric, 0),
                NULLIF((menu_item ->> 'l')::numeric, 0)
            )
            INTO v_unit_price
            FROM public.hotel_config hc,
                 jsonb_array_elements(
                     CASE WHEN jsonb_typeof(NULLIF(hc.menu_data::text, '')::jsonb) = 'array' THEN NULLIF(hc.menu_data::text, '')::jsonb ELSE '[]'::jsonb END
                 ) AS cat,
                 jsonb_array_elements(
                     CASE WHEN jsonb_typeof(cat -> 'items') = 'array' THEN cat -> 'items' ELSE '[]'::jsonb END
                 ) AS menu_item
            WHERE lower(hc.id) = lower(v_order.hotel_id)
              AND lower(trim(coalesce(menu_item ->> 'name', ''))) = lower(trim(coalesce(v_item.dish_name, '')))
            LIMIT 1;
        EXCEPTION WHEN OTHERS THEN
            v_unit_price := NULL;
        END;

        v_unit_price := COALESCE(v_unit_price, v_item.unit_price, 0);

        v_found_in_bill := false;
        v_new_bill := '[]'::jsonb;

        FOR v_idx IN 0 .. jsonb_array_length(v_bill) - 1
        LOOP
            v_elem := v_bill -> v_idx;
            IF NOT v_found_in_bill
               AND lower(trim(coalesce(v_elem ->> 'name', ''))) = lower(trim(coalesce(v_item.dish_name, '')))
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
                    'name', v_item.dish_name,
                    'size', upper(coalesce(v_item.size, 'M')),
                    'price', v_unit_price,
                    'qty', coalesce(v_item.qty, 1)
                )
            );
        END IF;

        v_bill := v_new_bill;
    END LOOP;

    v_host_id := coalesce(v_session.pending_device_id, v_session.host_device_id);

    -- 3. Lock host_device_id on table_sessions
    UPDATE public.table_sessions
    SET live_bill = v_bill,
        host_device_id = v_host_id,
        session_mode = 'HOST_LOCKED',
        host_verified_at = now(),
        pending_device_id = NULL,
        pending_expires_at = NULL
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'APPROVED',
        'order_id', p_order_id,
        'table_id', v_session.table_id,
        'host_device_id', v_host_id,
        'live_bill', v_bill
    );
END;
$$;

REVOKE ALL ON FUNCTION public.approve_pending_first_order(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.approve_pending_first_order(uuid, text) TO authenticated;

-- ----------------------------------------------------------------------------
-- 7. Companion Helper RPC: claim_table_host_direct
--    Used when Admin sets requireFirstOrderApproval = false (rush-hour fast mode).
--    Checks blocklist and atomically claims host_device_id on first order.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.claim_table_host_direct(
    p_table_id text,
    p_hotel_id text,
    p_device_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_session_id text := trim(coalesce(p_table_id, ''));
    v_clean_hotel_id text := trim(coalesce(p_hotel_id, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_block record;
    v_session record;
    v_hotel_prefix text;
BEGIN
    IF v_clean_session_id = '' OR v_clean_hotel_id = '' OR v_clean_device_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing parameters.');
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel_id), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_session_id) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Invalid hotel table scope.');
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_session_id)));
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

    IF FOUND THEN
        v_clean_session_id := v_session.table_id;
        IF v_session.host_device_id IS NOT NULL THEN
            IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
                RETURN jsonb_build_object('success', false, 'code', 'TABLE_ADMIN_LOCKED', 'message', 'Ordering is paused for this table.');
            ELSIF v_session.host_device_id <> v_clean_device_id THEN
                RETURN jsonb_build_object('success', false, 'code', 'HOST_ALREADY_ACTIVE', 'host_device_id', v_session.host_device_id, 'message', 'Host Active — ask table host to order');
            END IF;
        END IF;

        UPDATE public.table_sessions
        SET host_device_id = v_clean_device_id,
            session_mode = 'HOST_LOCKED',
            host_verified_at = coalesce(host_verified_at, now()),
            pending_device_id = NULL,
            pending_expires_at = NULL
        WHERE table_id = v_clean_session_id;
    ELSE
        INSERT INTO public.table_sessions (
            table_id, live_bill, discount_claimed, waiter_bell, payment_status,
            host_device_id, session_mode, host_verified_at
        )
        VALUES (
            v_clean_session_id, '[]'::jsonb, 0, false, 'PENDING',
            v_clean_device_id, 'HOST_LOCKED', now()
        );
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'HOST_CLAIMED',
        'table_id', v_clean_session_id,
        'host_device_id', v_clean_device_id
    );
END;
$$;

REVOKE ALL ON FUNCTION public.claim_table_host_direct(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_table_host_direct(text, text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 8. Companion Helper RPC: cancel_pending_first_order
--    Allows only the pending_device_id itself to cancel its own WAITING_APPROVAL request
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.cancel_pending_first_order(
    p_table_id text,
    p_hotel_id text,
    p_order_table_id text,
    p_device_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_session_id text := trim(coalesce(p_table_id, ''));
    v_clean_hotel_id text := trim(coalesce(p_hotel_id, ''));
    v_clean_order_table text := trim(coalesce(p_order_table_id, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_session record;
    v_hotel_prefix text;
    v_session_suffix text;
BEGIN
    IF v_clean_session_id = '' OR v_clean_hotel_id = '' OR v_clean_device_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT');
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel_id), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_session_id) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE');
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_session_id)));
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF NOT FOUND OR v_session.session_mode <> 'WAITING_APPROVAL' OR v_session.pending_device_id <> v_clean_device_id THEN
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
        pending_expires_at = NULL
    WHERE table_id = v_session.table_id;

    RETURN jsonb_build_object('success', true, 'code', 'CANCELLED', 'table_id', v_session.table_id);
END;
$$;

REVOKE ALL ON FUNCTION public.cancel_pending_first_order(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cancel_pending_first_order(text, text, text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 9. Companion Helper RPC: submit_verified_host_order
--    Server-side verification for subsequent orders by a Verified Host (Table or Room)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.submit_verified_host_order(
    p_table_id text,
    p_hotel_id text,
    p_order_table_id text,
    p_device_id text,
    p_dish_name text,
    p_size text,
    p_qty integer DEFAULT 1,
    p_unit_price numeric DEFAULT 0
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_session_id text := trim(coalesce(p_table_id, ''));
    v_clean_hotel_id text := trim(coalesce(p_hotel_id, ''));
    v_clean_order_table text := trim(coalesce(p_order_table_id, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
    v_qty integer := greatest(1, least(50, coalesce(p_qty, 1)));
    v_resolved_price numeric := greatest(0, coalesce(p_unit_price, 0));
    v_session record;
    v_block record;
    v_order_id uuid;
    v_bill jsonb;
    v_new_bill jsonb := '[]'::jsonb;
    v_elem jsonb;
    v_found boolean := false;
    v_idx integer;
    v_hotel_prefix text;
    v_session_suffix text;
BEGIN
    IF v_clean_session_id = '' OR v_clean_hotel_id = '' OR v_clean_device_id = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing order parameters.');
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel_id), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_session_id) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Table session does not belong to this hotel.');
    END IF;

    v_session_suffix := substring(v_clean_session_id from length(v_clean_hotel_id) + 2);
    IF v_clean_order_table = '' THEN
        v_clean_order_table := v_session_suffix;
    ELSIF lower(replace(v_clean_order_table, '-', '_')) <> lower(replace(v_session_suffix, '-', '_')) THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TABLE_SCOPE', 'message', 'Order table does not match verified session.');
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_session_id)));
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT blocked_until
    INTO v_block
    FROM public.blocked_order_devices
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND device_id = v_clean_device_id
      AND blocked_until > now()
    LIMIT 1;

    IF FOUND THEN
        RETURN jsonb_build_object('success', false, 'code', 'DEVICE_BLOCKED', 'message', 'Ordering from this device is blocked.');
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
            'message', 'Only the Verified Host can send orders directly.'
        );
    END IF;

    IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'TABLE_ADMIN_LOCKED',
            'message', 'Ordering is paused for this table. Please ask staff.'
        );
    END IF;

    IF v_session.host_device_id IS DISTINCT FROM v_clean_device_id THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_VERIFIED_HOST',
            'message', 'Only the Verified Host can send orders directly.'
        );
    END IF;

    BEGIN
        SELECT COALESCE(
            NULLIF((elem ->> lower(v_clean_size))::numeric, 0),
            NULLIF((elem ->> 'm')::numeric, 0),
            NULLIF((elem ->> 's')::numeric, 0),
            NULLIF((elem ->> 'l')::numeric, 0),
            v_resolved_price
        )
        INTO v_resolved_price
        FROM public.hotel_config hc,
             jsonb_array_elements(
                 CASE WHEN jsonb_typeof(NULLIF(hc.menu_data::text, '')::jsonb) = 'array' THEN NULLIF(hc.menu_data::text, '')::jsonb ELSE '[]'::jsonb END
             ) AS cat,
             jsonb_array_elements(
                 CASE WHEN jsonb_typeof(cat -> 'items') = 'array' THEN cat -> 'items' ELSE '[]'::jsonb END
             ) AS elem
        WHERE lower(hc.id) = lower(v_clean_hotel_id)
          AND lower(trim(coalesce(elem ->> 'name', ''))) = lower(v_clean_dish)
        LIMIT 1;
    EXCEPTION WHEN OTHERS THEN
        v_resolved_price := greatest(0, coalesce(p_unit_price, 0));
    END;

    v_resolved_price := greatest(0, coalesce(v_resolved_price, 0));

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
            v_elem := jsonb_set(v_elem, '{qty}', to_jsonb(coalesce((v_elem ->> 'qty')::integer, 0) + v_qty));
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

    RETURN jsonb_build_object(
        'success', true,
        'code', 'ORDERED',
        'order_id', v_order_id,
        'table_id', v_session.table_id,
        'live_bill', v_new_bill
    );
END;
$$;

REVOKE ALL ON FUNCTION public.submit_verified_host_order(text, text, text, text, text, text, integer, numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.submit_verified_host_order(text, text, text, text, text, text, integer, numeric) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 10. Anti-Spoof & Tenant-Isolation Trigger on table_sessions
--     Prevents anon browser clients from modifying host/check-in/payment/discount
--     columns or deleting rows outside SECURITY DEFINER RPCs, and prevents
--     authenticated owners from mutating other tenants' table_sessions rows.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.protect_table_sessions_security_columns()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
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
                NEW.session_mode := 'IDLE';
                NEW.pending_device_id := NULL;
                NEW.pending_expires_at := NULL;
                NEW.host_verified_at := NULL;
                NEW.is_room_checked_in := false;
                NEW.discount_claimed := 0;
                NEW.payment_status := 'PENDING';
            ELSIF TG_OP = 'UPDATE' THEN
                NEW.live_bill := OLD.live_bill;
                NEW.host_device_id := OLD.host_device_id;
                NEW.session_mode := OLD.session_mode;
                NEW.pending_device_id := OLD.pending_device_id;
                NEW.pending_expires_at := OLD.pending_expires_at;
                NEW.host_verified_at := OLD.host_verified_at;
                NEW.is_room_checked_in := OLD.is_room_checked_in;
                NEW.discount_claimed := OLD.discount_claimed;
                NEW.payment_status := OLD.payment_status;
            END IF;
        ELSIF auth.role() = 'authenticated' THEN
            v_target_table_id := lower(trim(coalesce(CASE WHEN TG_OP = 'DELETE' THEN OLD.table_id ELSE NEW.table_id END, '')));
            v_escaped_prefix := replace(replace(replace(v_caller_email, '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
            IF v_caller_email = '' OR v_target_table_id NOT LIKE v_escaped_prefix ESCAPE '\' THEN
                RAISE EXCEPTION 'Forbidden: cross-tenant table_sessions mutation denied';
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
--     server-verified PENDING items owned by the Verified Host.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.cancel_pending_invoice_item(
    p_table_id text,
    p_hotel_id text,
    p_order_table_id text,
    p_device_id text,
    p_dish_name text,
    p_size text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_session_id text := trim(coalesce(p_table_id, ''));
    v_clean_hotel_id text := trim(coalesce(p_hotel_id, ''));
    v_clean_order_table text := trim(coalesce(p_order_table_id, ''));
    v_clean_device_id text := trim(coalesce(p_device_id, ''));
    v_clean_dish text := trim(coalesce(p_dish_name, ''));
    v_clean_size text := upper(coalesce(nullif(trim(p_size), ''), 'M'));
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
    v_hotel_prefix text;
    v_session_suffix text;
BEGIN
    IF v_clean_session_id = '' OR v_clean_hotel_id = '' OR v_clean_device_id = '' OR v_clean_dish = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Missing parameters.');
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel_id), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_session_id) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Session does not belong to this hotel.');
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_session_id)));
    PERFORM set_config('app.restroflow_rpc', '1', true);

    SELECT *
    INTO v_session
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'code', 'SESSION_NOT_FOUND', 'message', 'Active session not found.');
    END IF;

    IF v_session.host_device_id = 'ADMIN_LOCKED' THEN
        RETURN jsonb_build_object('success', false, 'code', 'TABLE_ADMIN_LOCKED', 'message', 'Ordering is paused for this table.');
    END IF;

    IF v_session.host_device_id IS DISTINCT FROM v_clean_device_id THEN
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
        'cancelled_qty', v_cancel_qty,
        'live_bill', v_new_bill
    );
END;
$$;

REVOKE ALL ON FUNCTION public.cancel_pending_invoice_item(text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cancel_pending_invoice_item(text, text, text, text, text, text) TO anon, authenticated;

-- ----------------------------------------------------------------------------
-- 12. Strict Tenant & Role RLS Policies on Sensitive Tables
-- ----------------------------------------------------------------------------

-- table_sessions: anon can read & toggle waiter_bell (protect_table_sessions_security_columns
-- freezes live_bill, discount_claimed, payment_status, host_*, session_mode, is_room_checked_in);
-- authenticated owners manage only their own hotel_id-prefixed table_sessions
ALTER TABLE public.table_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.table_sessions FROM anon;
GRANT SELECT, INSERT, UPDATE ON public.table_sessions TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.table_sessions TO authenticated;

DROP POLICY IF EXISTS "Public read table_sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Anon bell signal insert table_sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Anon bell signal update table_sessions" ON public.table_sessions;
DROP POLICY IF EXISTS "Owner manage own table_sessions" ON public.table_sessions;

CREATE POLICY "Public read table_sessions"
    ON public.table_sessions
    FOR SELECT
    TO anon, authenticated
    USING (true);

CREATE POLICY "Anon bell signal insert table_sessions"
    ON public.table_sessions
    FOR INSERT
    TO anon
    WITH CHECK (true);

CREATE POLICY "Anon bell signal update table_sessions"
    ON public.table_sessions
    FOR UPDATE
    TO anon
    USING (true)
    WITH CHECK (true);

CREATE POLICY "Owner manage own table_sessions"
    ON public.table_sessions
    FOR ALL
    TO authenticated
    USING (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR lower(table_id) LIKE replace(replace(replace(lower(coalesce(auth.jwt() ->> 'email', '')), '\', '\\'), '%', '\%'), '_', '\_') || '\_%' ESCAPE '\'
    )
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR lower(table_id) LIKE replace(replace(replace(lower(coalesce(auth.jwt() ->> 'email', '')), '\', '\\'), '%', '\%'), '_', '\_') || '\_%' ESCAPE '\'
    );

-- active_orders: anon read-only (mutations go through SECURITY DEFINER RPCs);
-- authenticated owners can manage only their own hotel_id rows
ALTER TABLE public.active_orders ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.active_orders FROM anon;
GRANT SELECT ON public.active_orders TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.active_orders TO authenticated;

DROP POLICY IF EXISTS "Public read active_orders" ON public.active_orders;
DROP POLICY IF EXISTS "Owner manage own active_orders" ON public.active_orders;

CREATE POLICY "Public read active_orders"
    ON public.active_orders
    FOR SELECT
    TO anon, authenticated
    USING (true);

CREATE POLICY "Owner manage own active_orders"
    ON public.active_orders
    FOR ALL
    TO authenticated
    USING (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')))
    WITH CHECK (lower(hotel_id) = lower(coalesce(auth.jwt() ->> 'email', '')));

-- order_items: anon read-only; authenticated owners manage only items on own active_orders
ALTER TABLE public.order_items ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.order_items FROM anon;
GRANT SELECT ON public.order_items TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.order_items TO authenticated;

DROP POLICY IF EXISTS "Public read order_items" ON public.order_items;
DROP POLICY IF EXISTS "Owner manage own order_items" ON public.order_items;

CREATE POLICY "Public read order_items"
    ON public.order_items
    FOR SELECT
    TO anon, authenticated
    USING (true);

CREATE POLICY "Owner manage own order_items"
    ON public.order_items
    FOR ALL
    TO authenticated
    USING (
        EXISTS (
            SELECT 1
            FROM public.active_orders ao
            WHERE ao.id = order_id
              AND lower(ao.hotel_id) = lower(coalesce(auth.jwt() ->> 'email', ''))
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM public.active_orders ao
            WHERE ao.id = order_id
              AND lower(ao.hotel_id) = lower(coalesce(auth.jwt() ->> 'email', ''))
        )
    );

-- hotel_config: anon read-only; authenticated owners manage only their own config row
ALTER TABLE public.hotel_config ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.hotel_config FROM anon;
GRANT SELECT ON public.hotel_config TO anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.hotel_config TO authenticated;

DROP POLICY IF EXISTS "Public read hotel_config" ON public.hotel_config;
DROP POLICY IF EXISTS "Owner manage own hotel_config" ON public.hotel_config;

CREATE POLICY "Public read hotel_config"
    ON public.hotel_config
    FOR SELECT
    TO anon, authenticated
    USING (true);

CREATE POLICY "Owner manage own hotel_config"
    ON public.hotel_config
    FOR ALL
    TO authenticated
    USING (lower(id) = lower(coalesce(auth.jwt() ->> 'email', '')))
    WITH CHECK (lower(id) = lower(coalesce(auth.jwt() ->> 'email', '')));

-- subscriptions: deny anon completely; owner can read own row & insert initial trial row;
-- only verified server-role founders can update/delete subscriptions
ALTER TABLE public.subscriptions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.subscriptions FROM anon;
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
        lower(id) = lower(coalesce(auth.jwt() ->> 'email', ''))
        OR coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
    );

CREATE POLICY "Owner insert own initial subscription"
    ON public.subscriptions
    FOR INSERT
    TO authenticated
    WITH CHECK (
        coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') = 'founder'
        OR (
            lower(id) = lower(coalesce(auth.jwt() ->> 'email', ''))
            AND lower(coalesce(status, '')) IN ('active', 'trialing')
            AND coalesce(current_period_start, now()) <= now() + interval '1 day'
            AND coalesce(current_period_end, now()) <= now() + interval '31 days'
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

-- ----------------------------------------------------------------------------
-- 13. Server-Side RPC #5: claim_arcade_game_discount
--     Allows arcade / customer flows to persist discount_claimed safely up to
--     the hotel's configured game rule cap (clamped [0, 100]) with app.restroflow_rpc = '1'
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.claim_arcade_game_discount(
    p_table_id text,
    p_hotel_id text,
    p_requested_pct integer DEFAULT 0,
    p_game_key text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_clean_session_id text := trim(coalesce(p_table_id, ''));
    v_clean_hotel_id text := trim(coalesce(p_hotel_id, ''));
    v_clean_game text := lower(trim(coalesce(p_game_key, '')));
    v_req_pct integer := greatest(0, least(100, coalesce(p_requested_pct, 0)));
    v_hotel_prefix text;
    v_rules jsonb := '{}'::jsonb;
    v_cap_pct integer := 15;
    v_award_pct integer := 0;
    v_existing record;
    v_final_pct integer := 0;
BEGIN
    IF v_clean_session_id = '' OR v_clean_hotel_id = '' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_INPUT', 'message', 'Hotel and table identifiers are required.');
    END IF;

    v_hotel_prefix := replace(replace(replace(lower(v_clean_hotel_id), '\', '\\'), '%', '\%'), '_', '\_') || '\_%';
    IF lower(v_clean_session_id) NOT LIKE v_hotel_prefix ESCAPE '\' THEN
        RETURN jsonb_build_object('success', false, 'code', 'INVALID_TENANT_SCOPE', 'message', 'Session does not belong to specified hotel.');
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext(lower(v_clean_session_id)));
    PERFORM set_config('app.restroflow_rpc', '1', true);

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
    IF v_clean_game <> '' AND v_clean_game IN ('flappy', 'space', 'snake', 'brick', 'tower', 'hockey', 'arrow', 'rings') THEN
        v_cap_pct := coalesce(
            (v_rules ->> (v_clean_game || 'Disc'))::integer,
            CASE v_clean_game
                WHEN 'flappy' THEN 10
                WHEN 'space' THEN 15
                WHEN 'snake' THEN 12
                WHEN 'brick' THEN 8
                WHEN 'tower' THEN 15
                WHEN 'hockey' THEN 15
                WHEN 'arrow' THEN 12
                WHEN 'rings' THEN 10
                ELSE 15
            END
        );
    ELSE
        v_cap_pct := greatest(
            coalesce((v_rules ->> 'flappyDisc')::integer, 10),
            coalesce((v_rules ->> 'spaceDisc')::integer, 15),
            coalesce((v_rules ->> 'snakeDisc')::integer, 12),
            coalesce((v_rules ->> 'brickDisc')::integer, 8),
            coalesce((v_rules ->> 'towerDisc')::integer, 15),
            coalesce((v_rules ->> 'hockeyDisc')::integer, 15),
            coalesce((v_rules ->> 'arrowDisc')::integer, 12),
            coalesce((v_rules ->> 'ringsDisc')::integer, 10)
        );
    END IF;

    v_cap_pct := greatest(0, least(100, coalesce(v_cap_pct, 0)));
    v_award_pct := least(v_req_pct, v_cap_pct);

    SELECT *
    INTO v_existing
    FROM public.table_sessions
    WHERE lower(table_id) = lower(v_clean_session_id)
    FOR UPDATE;

    IF FOUND THEN
        v_final_pct := greatest(greatest(0, least(100, coalesce(v_existing.discount_claimed, 0))), v_award_pct);
        UPDATE public.table_sessions
        SET discount_claimed = v_final_pct
        WHERE table_id = v_existing.table_id;
        v_clean_session_id := v_existing.table_id;
    ELSE
        v_final_pct := v_award_pct;
        INSERT INTO public.table_sessions (
            table_id, live_bill, discount_claimed, waiter_bell, payment_status
        )
        VALUES (
            v_clean_session_id, '[]'::jsonb, v_final_pct, false, 'PENDING'
        );
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'code', 'DISCOUNT_APPLIED',
        'table_id', v_clean_session_id,
        'discount_claimed', v_final_pct,
        'cap_pct', v_cap_pct
    );
END;
$$;

REVOKE ALL ON FUNCTION public.claim_arcade_game_discount(text, text, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_arcade_game_discount(text, text, integer, text) TO anon, authenticated;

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

-- Reload PostgREST schema cache immediately so REST & RPC calls resolve without delay
NOTIFY pgrst, 'reload schema';
