-- ============================================================================
-- RestroFlow Part 2: Scaling, Caching Metadata, Indexes & Server Order Validation
-- Safe, idempotent migration (PostgreSQL / Supabase)
-- ============================================================================

SET local check_function_bodies = off;

-- ----------------------------------------------------------------------------
-- 1. config_version Column & Conditional Auto-Bump Trigger on hotel_config
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- 2. Non-Duplicate Core Indexes for Hot Queries (QR, Invoice, KDS, Validation)
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- 3. Server-Side Totals & Tax Recalculation Helper
-- ----------------------------------------------------------------------------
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

-- ----------------------------------------------------------------------------
-- 4. Authoritative Menu, Stock, Size, TIMED Schedule & Price Validation Helper
-- ----------------------------------------------------------------------------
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
-- 5. get_customer_hotel_config (Piggyback config_version & server_time)
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.get_customer_hotel_config(text);

CREATE OR REPLACE FUNCTION public.get_customer_hotel_config(
    p_qr_token text DEFAULT ''::text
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

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Invalid or expired table QR code.',
            'server_time', now()
        );
    END IF;

    IF coalesce(v_ctx.real_hotel_id, '') = '' THEN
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
-- 6. get_customer_table_invoice (Ultra-Slim + config_version & server_time)
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.get_customer_table_invoice(text, text);

CREATE OR REPLACE FUNCTION public.get_customer_table_invoice(
    p_qr_token text DEFAULT ''::text,
    p_host_secret text DEFAULT ''::text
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

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    IF coalesce(v_ctx.real_hotel_id, '') = '' THEN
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
-- 7. submit_table_first_order (Server Price/Stock/TIMED Validation & Totals)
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
    v_expires_at timestamptz;
    v_block record;
    v_session public.table_sessions%ROWTYPE;
    v_discount_claimed numeric := 0;
    v_order_id uuid;
    v_price_check jsonb;
    v_resolved_price numeric;
    v_line_total numeric := 0;
    v_cfg_version bigint := 1;
    v_totals jsonb := '{}'::jsonb;
    v_session_suffix text;
    v_pending_secret text;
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

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    IF coalesce(v_ctx.real_hotel_id, '') = '' THEN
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

    IF FOUND THEN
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
    v_totals := public._calculate_server_bill_totals(
        v_clean_hotel_id,
        jsonb_build_array(
            jsonb_build_object('name', v_clean_dish, 'size', v_clean_size, 'price', v_resolved_price, 'qty', v_qty)
        ),
        v_discount_claimed
    );

    UPDATE public.active_orders
    SET status = 'CANCELLED'
    WHERE lower(hotel_id) = lower(v_clean_hotel_id)
      AND status = 'WAITING_APPROVAL'
      AND (
          lower(table_id) = lower(v_clean_order_table)
          OR lower(table_id) = lower(v_clean_session_id)
      );

    BEGIN
        SELECT trim(coalesce(NULLIF(hc.rules_data::text, '')::jsonb ->> 'approvalTimeoutSec', ''))
        INTO v_raw_timeout
        FROM public.hotel_config hc
        WHERE lower(hc.id) = lower(v_clean_hotel_id)
        LIMIT 1;
    EXCEPTION WHEN OTHERS THEN
        v_raw_timeout := '';
    END;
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
-- 8. submit_verified_host_order (Server Price/Stock/TIMED Validation & Totals)
-- ----------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, integer, text);
DROP FUNCTION IF EXISTS public.submit_verified_host_order(text, text, text, text, integer, text, numeric);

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

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TABLE_TOKEN',
            'message', 'Please scan the QR code on your table.',
            'server_time', now()
        );
    END IF;

    IF coalesce(v_ctx.real_hotel_id, '') = '' THEN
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
