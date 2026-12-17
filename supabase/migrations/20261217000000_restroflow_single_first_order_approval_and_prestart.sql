-- ============================================================================
-- RestroFlow Single 1st-Order Approval & Admin Pre-Start Table Session Migration
-- Fixes:
--   1. Allow PRE_APPROVED session_mode so manual Admin table-start persists
--      in table_sessions and skips 1st-order approval countdown cleanly.
--   2. Add get_server_time() RPC for Admin/Customer clock skew resilience.
--   3. Add admin_start_table_session() & admin_reject_pending_first_order()
--      RPCs with strict tenant isolation & trigger bypass flag.
--   4. Update _safe_customer_session_json(), claim_table_host_direct(),
--      approve_pending_first_order(), and submit_table_first_order() so:
--        - Approved 1st orders immediately activate HOST_LOCKED + bill + KDS.
--        - Pre-approved tables / approval-disabled tables never ask again.
--        - Hotel Rooms remain strictly 4-Digit Check-In PIN locked.
-- 100% idempotent; safe for supabase db reset / Supabase SQL Editor.
-- ============================================================================

SET local check_function_bodies = off;

-- ----------------------------------------------------------------------------
-- 1. Extend table_sessions.session_mode CHECK constraint to include PRE_APPROVED
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    ALTER TABLE public.table_sessions DROP CONSTRAINT IF EXISTS table_sessions_session_mode_check;
    ALTER TABLE public.table_sessions
        ADD CONSTRAINT table_sessions_session_mode_check
        CHECK ((session_mode = ANY (ARRAY['IDLE'::text, 'PRE_APPROVED'::text, 'WAITING_APPROVAL'::text, 'HOST_LOCKED'::text, 'ROOM_CHECKED_IN'::text])));
END $$;

-- ----------------------------------------------------------------------------
-- 2. Lightweight Server Time Sync RPC (prevents skewed PC clocks expiring timers)
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- 3. Update _safe_customer_session_json with is_pre_approved flag
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public._safe_customer_session_json(
    p_session public.table_sessions,
    p_host_secret text DEFAULT ''::text,
    p_public_table_id text DEFAULT ''::text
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

-- ----------------------------------------------------------------------------
-- 4. Admin Manual Table Pre-Start / Idle Toggle RPC (Dining Tables Only)
-- ----------------------------------------------------------------------------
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

    -- START / Pre-Approve flow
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

        -- Cancel any leftover expired WAITING_APPROVAL order on this table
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

-- ----------------------------------------------------------------------------
-- 5. Transactional Admin Reject Pending 1st Order RPC
-- ----------------------------------------------------------------------------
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
-- 6. Harden approve_pending_first_order (founder-safe + SUCCESS_PAID guard)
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

    -- Promote active_orders -> PENDING (fires KDS Realtime + Siren)
    UPDATE public.active_orders
    SET status = 'PENDING'
    WHERE id = p_order_id;

    v_host_id := coalesce(v_session.pending_device_id, v_session.host_device_id);
    v_host_secret := coalesce(
        NULLIF(trim(coalesce(v_session.pending_claim_secret, '')), ''),
        replace(pg_catalog.gen_random_uuid()::text, '-', '') || substring(md5(random()::text || clock_timestamp()::text || coalesce(v_host_id, '')), 1, 16)
    );

    -- Activate table session immediately as HOST_LOCKED with 1st order in live_bill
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

-- ----------------------------------------------------------------------------
-- 7. Update claim_table_host_direct: honor PRE_APPROVED session_mode on tables
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.claim_table_host_direct(text, text, text);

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
-- 8. Update submit_table_first_order: skip WAITING_APPROVAL when PRE_APPROVED
--    or requireFirstOrderApproval=false (atomic direct PENDING + HOST_LOCKED)
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, integer, text);
DROP FUNCTION IF EXISTS public.submit_table_first_order(text, text, text, text, integer, text, numeric);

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

    -- Server-authoritative menu, stock, size, local TIMED schedule & price check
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

    -- Direct instant activation if Admin already started/pre-approved table OR approval toggle is OFF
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

    -- Single 1st-Order Approval Gate with configured countdown timer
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
