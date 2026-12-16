-- SAMGROVE Production PostgreSQL Row-Level Security (RLS) Migration (Hardened v2)
--
-- Security Architecture (Zero Blind GUC Trust):
--   1. Custom `app.*` GUCs are NEVER trusted by RLS policies because any PostgreSQL
--      session can mutate them via SET or set_config().
--   2. Context verification runs inside `samgrove_security.authorize_tx_context(...)`,
--      a SECURITY DEFINER gatekeeper (transferred to samgrove_security_owner by migration 0002, search_path = pg_catalog)
--      that validates:
--        a) HMAC-SHA256 signature against `samgrove_security.signing_secrets` (unreadable by runtime)
--        b) Fresh timestamp window (+/- 60 seconds) + transactionally recorded nonce replay check
--           (strict at-most-once behavior across rolled-back transactions remains a rollout blocker)
--        c) Live DB identity/membership truth in `public.users`, `public.tenants`, `public.tenant_memberships`
--        d) Exact binding to (pg_backend_pid(), pg_current_xact_id()) in `samgrove_security.tx_contexts`
--   3. RLS policies read ONLY `samgrove_security.current_mode()`, `current_tenant_id()`,
--      and `current_user_uid()`, all pinned to `pg_current_xact_id_if_assigned()`.
--   4. ALL 27 tables in `src/db/schema.ts` enforce ENABLE + FORCE ROW LEVEL SECURITY.

-- ============================================================================
-- 0. PRIVATE SECURITY SCHEMA & UNSPOOFABLE CONTEXT STATE
-- ============================================================================
CREATE SCHEMA IF NOT EXISTS samgrove_security;
REVOKE ALL ON SCHEMA samgrove_security FROM PUBLIC;

CREATE TABLE IF NOT EXISTS samgrove_security.signing_secrets (
  id integer PRIMARY KEY,
  hmac_secret text NOT NULL,
  rotated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON TABLE samgrove_security.signing_secrets FROM PUBLIC;

CREATE UNLOGGED TABLE IF NOT EXISTS samgrove_security.tx_contexts (
  backend_pid integer NOT NULL,
  tx_id xid8 NOT NULL,
  mode text NOT NULL,
  tenant_id uuid,
  user_uid text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (backend_pid, tx_id)
);
REVOKE ALL ON TABLE samgrove_security.tx_contexts FROM PUBLIC;

CREATE TABLE IF NOT EXISTS samgrove_security.used_nonces (
  nonce text PRIMARY KEY,
  expires_at timestamptz NOT NULL
);
REVOKE ALL ON TABLE samgrove_security.used_nonces FROM PUBLIC;
-- This table is logged so nonce claims survive PostgreSQL crash recovery and failover.

CREATE UNLOGGED TABLE IF NOT EXISTS samgrove_security.gatekeeper_locks (
  backend_pid integer NOT NULL,
  tx_id xid8 NOT NULL,
  purpose text NOT NULL,
  PRIMARY KEY (backend_pid, tx_id)
);
REVOKE ALL ON TABLE samgrove_security.gatekeeper_locks FROM PUBLIC;

-- Pure-PostgreSQL RFC 2104 HMAC-SHA256 using built-in pg_catalog.sha256 (no extensions required)
CREATE OR REPLACE FUNCTION samgrove_security._hmac_sha256_hex(p_key text, p_message text)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_key bytea := pg_catalog.convert_to(p_key, 'UTF8');
  v_ipad bytea := pg_catalog.decode(pg_catalog.repeat('36', 64), 'hex');
  v_opad bytea := pg_catalog.decode(pg_catalog.repeat('5c', 64), 'hex');
  v_i integer;
  v_b integer;
BEGIN
  IF pg_catalog.length(v_key) > 64 THEN
    v_key := pg_catalog.sha256(v_key);
  END IF;
  IF pg_catalog.length(v_key) < 64 THEN
    v_key := v_key || pg_catalog.decode(pg_catalog.repeat('00', 64 - pg_catalog.length(v_key)), 'hex');
  END IF;
  FOR v_i IN 0..63 LOOP
    v_b := pg_catalog.get_byte(v_key, v_i);
    v_ipad := pg_catalog.set_byte(v_ipad, v_i, v_b # 54);
    v_opad := pg_catalog.set_byte(v_opad, v_i, v_b # 92);
  END LOOP;
  RETURN pg_catalog.encode(
    pg_catalog.sha256(v_opad || pg_catalog.sha256(v_ipad || pg_catalog.convert_to(p_message, 'UTF8'))),
    'hex'
  );
END;
$$;
REVOKE ALL ON FUNCTION samgrove_security._hmac_sha256_hex(text, text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION samgrove_security._constant_time_eq(p_a text, p_b text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_len integer;
  v_diff integer := 0;
  v_i integer;
BEGIN
  IF p_a IS NULL OR p_b IS NULL THEN
    RETURN false;
  END IF;
  v_len := pg_catalog.length(p_a);
  IF v_len <> pg_catalog.length(p_b) THEN
    RETURN false;
  END IF;
  FOR v_i IN 1..v_len LOOP
    v_diff := v_diff | (pg_catalog.ascii(pg_catalog.substr(p_a, v_i, 1)) # pg_catalog.ascii(pg_catalog.substr(p_b, v_i, 1)));
  END LOOP;
  RETURN v_diff = 0;
END;
$$;
REVOKE ALL ON FUNCTION samgrove_security._constant_time_eq(text, text) FROM PUBLIC;

-- Verifies HMAC signature, nonce replay protection, and live DB identity/membership state,
-- then binds context strictly to the active transaction's (backend_pid, pg_current_xact_id()).
CREATE OR REPLACE FUNCTION samgrove_security.authorize_tx_context(
  p_mode text,
  p_tenant_id text,
  p_user_uid text,
  p_issued_at_epoch bigint,
  p_nonce text,
  p_signature text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_secret text;
  v_canonical text;
  v_expected_sig text;
  v_now_epoch bigint;
  v_tenant_uuid uuid := NULL;
  v_xid xid8;
  v_authorized boolean := false;
BEGIN
  IF p_mode IS NULL OR p_mode NOT IN (
    'tenant_scoped',
    'platform_owner',
    'licensing_authority',
    'licensing_runtime',
    'auth_lookup',
    'public_inquiry',
    'public_catalog',
    'system_seed'
  ) THEN
    RAISE EXCEPTION 'Unauthorized RLS context mode' USING ERRCODE = '42501';
  END IF;

  IF p_user_uid IS NULL OR pg_catalog.btrim(p_user_uid) = '' THEN
    RAISE EXCEPTION 'RLS context requires non-empty user_uid' USING ERRCODE = '42501';
  END IF;

  IF p_issued_at_epoch IS NULL OR p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{32}$'
     OR p_signature IS NULL OR p_signature !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'Malformed RLS context proof' USING ERRCODE = '42501';
  END IF;

  v_now_epoch := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()))::bigint;
  IF p_issued_at_epoch < v_now_epoch - 60 OR p_issued_at_epoch > v_now_epoch + 60 THEN
    RAISE EXCEPTION 'Expired RLS context proof' USING ERRCODE = '42501';
  END IF;

  SELECT s.hmac_secret INTO v_secret
  FROM samgrove_security.signing_secrets s
  WHERE s.id = 1
  LIMIT 1;

  IF v_secret IS NULL OR pg_catalog.length(v_secret) < 32 THEN
    RAISE EXCEPTION 'RLS context signing secret is not provisioned' USING ERRCODE = '42501';
  END IF;

  v_canonical := p_mode || '|' || COALESCE(p_tenant_id, '') || '|' || p_user_uid || '|' || p_issued_at_epoch::text || '|' || p_nonce;
  v_expected_sig := samgrove_security._hmac_sha256_hex(v_secret, v_canonical);

  IF NOT samgrove_security._constant_time_eq(p_signature, v_expected_sig) THEN
    RAISE EXCEPTION 'Invalid RLS context signature' USING ERRCODE = '42501';
  END IF;

  -- Single-use nonce enforcement (prevents replay even within 60s window)
  DELETE FROM samgrove_security.used_nonces WHERE expires_at < pg_catalog.clock_timestamp();
  BEGIN
    INSERT INTO samgrove_security.used_nonces (nonce, expires_at)
    VALUES (p_nonce, pg_catalog.clock_timestamp() + interval '120 seconds');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'Replayed RLS context nonce rejected' USING ERRCODE = '42501';
  END;

  IF p_tenant_id IS NOT NULL AND pg_catalog.btrim(p_tenant_id) <> '' THEN
    IF p_tenant_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
      RAISE EXCEPTION 'Invalid tenant UUID in RLS context' USING ERRCODE = '42501';
    END IF;
    v_tenant_uuid := p_tenant_id::uuid;
  END IF;

  v_xid := pg_catalog.pg_current_xact_id();

  -- Database-truth checks for privileged and tenant-scoped modes using a transaction-scoped
  -- gatekeeper lock (prevents FORCE ROW LEVEL SECURITY catch-22 when migration owner lacks BYPASSRLS)
  INSERT INTO samgrove_security.gatekeeper_locks (backend_pid, tx_id, purpose)
  VALUES (pg_catalog.pg_backend_pid(), v_xid, 'authorize')
  ON CONFLICT (backend_pid, tx_id) DO UPDATE SET purpose = EXCLUDED.purpose;

  BEGIN
    IF p_mode = 'platform_owner' THEN
      SELECT EXISTS (
        SELECT 1 FROM public.users u
        WHERE u.uid = p_user_uid AND u.is_platform_owner = true AND u.status = 'active'
      ) INTO v_authorized;
      IF NOT v_authorized THEN
        RAISE EXCEPTION 'DB identity verification failed for platform_owner' USING ERRCODE = '42501';
      END IF;
    ELSIF p_mode = 'licensing_authority' THEN
      SELECT EXISTS (
        SELECT 1 FROM public.users u
        WHERE u.uid = p_user_uid
          AND u.status = 'active'
          AND (
            u.is_platform_owner = true
            OR EXISTS (
              SELECT 1
              FROM public.tenant_memberships tm
              JOIN public.roles r ON r.id = tm.role_id
              JOIN public.tenants t ON t.id = tm.tenant_id
              WHERE tm.user_uid = u.uid
                AND tm.status = 'active'
                AND t.status = 'active'
                AND t.tenant_type = 'primary'
                AND t.slug = 'samgrove-primary'
                AND r.slug IN ('platform_owner', 'licensing_officer')
            )
          )
      ) INTO v_authorized;
      IF NOT v_authorized THEN
        RAISE EXCEPTION 'DB identity verification failed for licensing_authority' USING ERRCODE = '42501';
      END IF;
    ELSIF p_mode = 'tenant_scoped' THEN
      IF v_tenant_uuid IS NULL THEN
        RAISE EXCEPTION 'tenant_scoped mode requires tenant UUID' USING ERRCODE = '42501';
      END IF;
      SELECT EXISTS (
        SELECT 1 FROM public.users u
        WHERE u.uid = p_user_uid
          AND u.status = 'active'
          AND (
            (u.is_platform_owner = true AND EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = v_tenant_uuid))
            OR EXISTS (
              SELECT 1
              FROM public.tenant_memberships tm
              JOIN public.tenants t ON t.id = tm.tenant_id
              WHERE tm.user_uid = u.uid
                AND tm.tenant_id = v_tenant_uuid
                AND tm.status = 'active'
                AND t.status <> 'suspended'
            )
          )
      ) INTO v_authorized;
      IF NOT v_authorized THEN
        RAISE EXCEPTION 'DB membership verification failed for tenant_scoped' USING ERRCODE = '42501';
      END IF;
    END IF;
  EXCEPTION WHEN OTHERS THEN
    DELETE FROM samgrove_security.gatekeeper_locks
    WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = v_xid;
    RAISE;
  END;

  DELETE FROM samgrove_security.gatekeeper_locks
  WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = v_xid;

  DELETE FROM samgrove_security.tx_contexts
  WHERE backend_pid = pg_catalog.pg_backend_pid()
     OR expires_at < pg_catalog.clock_timestamp();

  INSERT INTO samgrove_security.tx_contexts (backend_pid, tx_id, mode, tenant_id, user_uid, expires_at)
  VALUES (
    pg_catalog.pg_backend_pid(),
    v_xid,
    p_mode,
    v_tenant_uuid,
    p_user_uid,
    pg_catalog.clock_timestamp() + interval '10 minutes'
  );
END;
$$;
REVOKE ALL ON FUNCTION samgrove_security.authorize_tx_context(text, text, text, bigint, text, text) FROM PUBLIC;

-- Narrowly scoped SECURITY DEFINER user sync so runtime role never holds direct INSERT/UPDATE on public.users
CREATE OR REPLACE FUNCTION samgrove_security.sync_authenticated_user(
  p_uid text,
  p_email text,
  p_display_name text,
  p_grant_owner boolean,
  p_issued_at_epoch bigint,
  p_nonce text,
  p_signature text
)
RETURNS TABLE (
  uid text,
  email text,
  display_name text,
  is_platform_owner boolean,
  status text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
#variable_conflict use_column
DECLARE
  v_secret text;
  v_canonical text;
  v_expected_sig text;
  v_now_epoch bigint;
BEGIN
  IF p_uid IS NULL OR pg_catalog.btrim(p_uid) = '' OR p_email IS NULL OR pg_catalog.btrim(p_email) = '' THEN
    RAISE EXCEPTION 'Invalid user sync identity' USING ERRCODE = '42501';
  END IF;
  IF p_nonce IS NULL OR pg_catalog.length(p_nonce) < 16 OR p_signature IS NULL OR p_signature !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'Malformed user sync proof' USING ERRCODE = '42501';
  END IF;

  v_now_epoch := pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.clock_timestamp()))::bigint;
  IF pg_catalog.abs(v_now_epoch - p_issued_at_epoch) > 60 THEN
    RAISE EXCEPTION 'Expired user sync proof' USING ERRCODE = '42501';
  END IF;

  SELECT s.hmac_secret INTO v_secret FROM samgrove_security.signing_secrets s WHERE s.id = 1 LIMIT 1;
  IF v_secret IS NULL OR pg_catalog.length(v_secret) < 32 THEN
    RAISE EXCEPTION 'RLS context signing secret is not provisioned' USING ERRCODE = '42501';
  END IF;

  v_canonical := 'sync_user|' || p_uid || '|' || CASE WHEN p_grant_owner THEN 'true' ELSE 'false' END || '|' || p_issued_at_epoch::text || '|' || p_nonce;
  v_expected_sig := samgrove_security._hmac_sha256_hex(v_secret, v_canonical);
  IF NOT samgrove_security._constant_time_eq(p_signature, v_expected_sig) THEN
    RAISE EXCEPTION 'Invalid user sync signature' USING ERRCODE = '42501';
  END IF;

  DELETE FROM samgrove_security.used_nonces WHERE expires_at < pg_catalog.clock_timestamp();
  BEGIN
    INSERT INTO samgrove_security.used_nonces (nonce, expires_at)
    VALUES (p_nonce, pg_catalog.clock_timestamp() + interval '120 seconds');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'Replayed user sync nonce rejected' USING ERRCODE = '42501';
  END;

  INSERT INTO samgrove_security.gatekeeper_locks (backend_pid, tx_id, purpose)
  VALUES (pg_catalog.pg_backend_pid(), pg_catalog.pg_current_xact_id(), 'sync_user')
  ON CONFLICT (backend_pid, tx_id) DO UPDATE SET purpose = EXCLUDED.purpose;

  BEGIN
    RETURN QUERY
    INSERT INTO public.users (uid, email, display_name, is_platform_owner, last_seen_at)
    VALUES (p_uid, p_email, p_display_name, p_grant_owner, pg_catalog.clock_timestamp())
    ON CONFLICT (uid) DO UPDATE SET
      email = EXCLUDED.email,
      display_name = EXCLUDED.display_name,
      last_seen_at = pg_catalog.clock_timestamp(),
      is_platform_owner = CASE
        WHEN p_grant_owner THEN true
        ELSE public.users.is_platform_owner
      END
    RETURNING public.users.uid, public.users.email, public.users.display_name, public.users.is_platform_owner, public.users.status;
  EXCEPTION WHEN OTHERS THEN
    DELETE FROM samgrove_security.gatekeeper_locks
    WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = pg_catalog.pg_current_xact_id();
    RAISE;
  END;

  DELETE FROM samgrove_security.gatekeeper_locks
  WHERE backend_pid = pg_catalog.pg_backend_pid() AND tx_id = pg_catalog.pg_current_xact_id();
END;
$$;
REVOKE ALL ON FUNCTION samgrove_security.sync_authenticated_user(text, text, text, boolean, bigint, text, text) FROM PUBLIC;

-- Read-only transaction context accessors used inside RLS policies
CREATE OR REPLACE FUNCTION samgrove_security.current_mode()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT tc.mode
  FROM samgrove_security.tx_contexts tc
  WHERE tc.backend_pid = pg_catalog.pg_backend_pid()
    AND tc.tx_id = pg_catalog.pg_current_xact_id_if_assigned()
    AND tc.expires_at > pg_catalog.clock_timestamp()
  LIMIT 1;
$$;
REVOKE ALL ON FUNCTION samgrove_security.current_mode() FROM PUBLIC;

CREATE OR REPLACE FUNCTION samgrove_security.current_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT tc.tenant_id
  FROM samgrove_security.tx_contexts tc
  WHERE tc.backend_pid = pg_catalog.pg_backend_pid()
    AND tc.tx_id = pg_catalog.pg_current_xact_id_if_assigned()
    AND tc.expires_at > pg_catalog.clock_timestamp()
  LIMIT 1;
$$;
REVOKE ALL ON FUNCTION samgrove_security.current_tenant_id() FROM PUBLIC;

CREATE OR REPLACE FUNCTION samgrove_security.current_user_uid()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT tc.user_uid
  FROM samgrove_security.tx_contexts tc
  WHERE tc.backend_pid = pg_catalog.pg_backend_pid()
    AND tc.tx_id = pg_catalog.pg_current_xact_id_if_assigned()
    AND tc.expires_at > pg_catalog.clock_timestamp()
  LIMIT 1;
$$;
REVOKE ALL ON FUNCTION samgrove_security.current_user_uid() FROM PUBLIC;

CREATE OR REPLACE FUNCTION samgrove_security._in_gatekeeper(p_purpose text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM samgrove_security.gatekeeper_locks gl
    WHERE gl.backend_pid = pg_catalog.pg_backend_pid()
      AND gl.tx_id = pg_catalog.pg_current_xact_id_if_assigned()
      AND gl.purpose = p_purpose
  );
$$;
REVOKE ALL ON FUNCTION samgrove_security._in_gatekeeper(text) FROM PUBLIC;

-- ============================================================================
-- A. TENANT-SCOPED & TENANT REGISTRY TABLES (6 Tables)
-- ============================================================================

-- 1. tenants
ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenants_select ON public.tenants;
DROP POLICY IF EXISTS tenants_insert ON public.tenants;
DROP POLICY IF EXISTS tenants_update ON public.tenants;
DROP POLICY IF EXISTS tenants_delete ON public.tenants;

CREATE POLICY tenants_select ON public.tenants FOR SELECT USING (
  samgrove_security._in_gatekeeper('authorize')
  OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND id = samgrove_security.current_tenant_id())
  OR (
    samgrove_security.current_mode() = 'auth_lookup'
    AND samgrove_security.current_user_uid() IS NOT NULL
    AND (
      slug = 'samgrove-primary'
      OR EXISTS (
        SELECT 1 FROM public.tenant_memberships tm
        WHERE tm.tenant_id = tenants.id AND tm.user_uid = samgrove_security.current_user_uid()
      )
    )
  )
  OR (samgrove_security.current_mode() = 'public_inquiry' AND slug = 'samgrove-primary' AND tenant_type = 'primary')
);
CREATE POLICY tenants_insert ON public.tenants FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY tenants_update ON public.tenants FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY tenants_delete ON public.tenants FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 2. tenant_memberships
ALTER TABLE public.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_memberships_isolation ON public.tenant_memberships;
DROP POLICY IF EXISTS tenant_memberships_select ON public.tenant_memberships;
DROP POLICY IF EXISTS tenant_memberships_insert ON public.tenant_memberships;
DROP POLICY IF EXISTS tenant_memberships_update ON public.tenant_memberships;
DROP POLICY IF EXISTS tenant_memberships_delete ON public.tenant_memberships;

CREATE POLICY tenant_memberships_select ON public.tenant_memberships FOR SELECT USING (
  samgrove_security._in_gatekeeper('authorize')
  OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
  OR (samgrove_security.current_mode() = 'auth_lookup' AND user_uid = samgrove_security.current_user_uid())
);
CREATE POLICY tenant_memberships_insert ON public.tenant_memberships FOR INSERT WITH CHECK (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (
    samgrove_security.current_mode() = 'tenant_scoped'
    AND tenant_id = samgrove_security.current_tenant_id()
    AND EXISTS (
      SELECT 1 FROM public.roles r
      WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
    )
  )
);
CREATE POLICY tenant_memberships_update ON public.tenant_memberships FOR UPDATE
  USING (
    samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
    OR (
      samgrove_security.current_mode() = 'tenant_scoped'
      AND tenant_id = samgrove_security.current_tenant_id()
      AND EXISTS (
        SELECT 1 FROM public.roles r
        WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
      )
    )
  )
  WITH CHECK (
    samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
    OR (
      samgrove_security.current_mode() = 'tenant_scoped'
      AND tenant_id = samgrove_security.current_tenant_id()
      AND EXISTS (
        SELECT 1 FROM public.roles r
        WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
      )
    )
  );
CREATE POLICY tenant_memberships_delete ON public.tenant_memberships FOR DELETE USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (
    samgrove_security.current_mode() = 'tenant_scoped'
    AND tenant_id = samgrove_security.current_tenant_id()
    AND EXISTS (
      SELECT 1 FROM public.roles r
      WHERE r.id = tenant_memberships.role_id AND r.scope = 'tenant'
    )
  )
);

-- 3. tenant_modules
ALTER TABLE public.tenant_modules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_modules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_modules_isolation ON public.tenant_modules;
DROP POLICY IF EXISTS tenant_modules_select ON public.tenant_modules;
DROP POLICY IF EXISTS tenant_modules_insert ON public.tenant_modules;
DROP POLICY IF EXISTS tenant_modules_update ON public.tenant_modules;
DROP POLICY IF EXISTS tenant_modules_delete ON public.tenant_modules;

CREATE POLICY tenant_modules_select ON public.tenant_modules FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY tenant_modules_insert ON public.tenant_modules FOR INSERT WITH CHECK (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY tenant_modules_update ON public.tenant_modules FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed') OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id()))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed') OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id()));
CREATE POLICY tenant_modules_delete ON public.tenant_modules FOR DELETE USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);

-- 4. tenant_domains
ALTER TABLE public.tenant_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_domains FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_domains_isolation ON public.tenant_domains;
DROP POLICY IF EXISTS tenant_domains_select ON public.tenant_domains;
DROP POLICY IF EXISTS tenant_domains_insert ON public.tenant_domains;
DROP POLICY IF EXISTS tenant_domains_update ON public.tenant_domains;
DROP POLICY IF EXISTS tenant_domains_delete ON public.tenant_domains;

CREATE POLICY tenant_domains_select ON public.tenant_domains FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY tenant_domains_insert ON public.tenant_domains FOR INSERT WITH CHECK (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY tenant_domains_update ON public.tenant_domains FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed') OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id()))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed') OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id()));
CREATE POLICY tenant_domains_delete ON public.tenant_domains FOR DELETE USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);

-- 5. samgrove_inquiries
ALTER TABLE public.samgrove_inquiries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.samgrove_inquiries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS samgrove_inquiries_isolation ON public.samgrove_inquiries;
DROP POLICY IF EXISTS samgrove_inquiries_select ON public.samgrove_inquiries;
DROP POLICY IF EXISTS samgrove_inquiries_insert ON public.samgrove_inquiries;
DROP POLICY IF EXISTS samgrove_inquiries_update ON public.samgrove_inquiries;
DROP POLICY IF EXISTS samgrove_inquiries_delete ON public.samgrove_inquiries;

CREATE POLICY samgrove_inquiries_select ON public.samgrove_inquiries FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY samgrove_inquiries_insert ON public.samgrove_inquiries FOR INSERT WITH CHECK (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
  OR (
    samgrove_security.current_mode() = 'public_inquiry'
    AND EXISTS (
      SELECT 1 FROM public.tenants t
      WHERE t.id = samgrove_inquiries.tenant_id AND t.slug = 'samgrove-primary' AND t.tenant_type = 'primary'
    )
  )
);
CREATE POLICY samgrove_inquiries_update ON public.samgrove_inquiries FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed') OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id()))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed') OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id()));
CREATE POLICY samgrove_inquiries_delete ON public.samgrove_inquiries FOR DELETE USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
);

-- 6. audit_logs (Hybrid: tenant-scoped when tenant_id IS NOT NULL; licensing/platform when tenant_id IS NULL)
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_logs_select ON public.audit_logs;
DROP POLICY IF EXISTS audit_logs_insert ON public.audit_logs;
DROP POLICY IF EXISTS audit_logs_update ON public.audit_logs;
DROP POLICY IF EXISTS audit_logs_delete ON public.audit_logs;

CREATE POLICY audit_logs_select ON public.audit_logs FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (tenant_id IS NOT NULL AND samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
  OR (tenant_id IS NULL AND samgrove_security.current_mode() IN ('licensing_authority', 'licensing_runtime'))
);
CREATE POLICY audit_logs_insert ON public.audit_logs FOR INSERT WITH CHECK (
  samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (tenant_id IS NOT NULL AND samgrove_security.current_mode() = 'tenant_scoped' AND tenant_id = samgrove_security.current_tenant_id())
  OR (tenant_id IS NULL AND samgrove_security.current_mode() IN ('licensing_authority', 'licensing_runtime'))
);
CREATE POLICY audit_logs_update ON public.audit_logs FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY audit_logs_delete ON public.audit_logs FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- ============================================================================
-- B. CENTRAL LICENSING OPERATIONAL TABLES (11 Tables)
-- ============================================================================

-- 7. licensed_companies
ALTER TABLE public.licensed_companies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.licensed_companies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS licensed_companies_select ON public.licensed_companies;
DROP POLICY IF EXISTS licensed_companies_insert ON public.licensed_companies;
DROP POLICY IF EXISTS licensed_companies_update ON public.licensed_companies;
DROP POLICY IF EXISTS licensed_companies_delete ON public.licensed_companies;

CREATE POLICY licensed_companies_select ON public.licensed_companies FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')
  OR (linked_tenant_id IS NOT NULL AND samgrove_security.current_mode() = 'tenant_scoped' AND linked_tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY licensed_companies_insert ON public.licensed_companies FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY licensed_companies_update ON public.licensed_companies FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY licensed_companies_delete ON public.licensed_companies FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 8. company_licenses
ALTER TABLE public.company_licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_licenses FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS company_licenses_select ON public.company_licenses;
DROP POLICY IF EXISTS company_licenses_insert ON public.company_licenses;
DROP POLICY IF EXISTS company_licenses_update ON public.company_licenses;
DROP POLICY IF EXISTS company_licenses_delete ON public.company_licenses;

CREATE POLICY company_licenses_select ON public.company_licenses FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')
  OR (linked_tenant_id IS NOT NULL AND samgrove_security.current_mode() = 'tenant_scoped' AND linked_tenant_id = samgrove_security.current_tenant_id())
);
CREATE POLICY company_licenses_insert ON public.company_licenses FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY company_licenses_update ON public.company_licenses FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY company_licenses_delete ON public.company_licenses FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 9. license_entitlements (linked-tenant read for module entitlement checks; writes restricted to licensing authority)
ALTER TABLE public.license_entitlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_entitlements FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_entitlements_select ON public.license_entitlements;
DROP POLICY IF EXISTS license_entitlements_insert ON public.license_entitlements;
DROP POLICY IF EXISTS license_entitlements_update ON public.license_entitlements;
DROP POLICY IF EXISTS license_entitlements_delete ON public.license_entitlements;

CREATE POLICY license_entitlements_select ON public.license_entitlements FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')
  OR (
    samgrove_security.current_mode() = 'tenant_scoped'
    AND EXISTS (
      SELECT 1 FROM public.company_licenses cl
      WHERE cl.id = license_entitlements.license_id AND cl.linked_tenant_id = samgrove_security.current_tenant_id()
    )
  )
);
CREATE POLICY license_entitlements_insert ON public.license_entitlements FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_entitlements_update ON public.license_entitlements FOR UPDATE
  USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'))
  WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_entitlements_delete ON public.license_entitlements FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 10..17: Strict Central Licensing-only operational tables (ZERO tenant user access)
-- 10. company_branches
ALTER TABLE public.company_branches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_branches FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS company_branches_select ON public.company_branches;
DROP POLICY IF EXISTS company_branches_insert ON public.company_branches;
DROP POLICY IF EXISTS company_branches_update ON public.company_branches;
DROP POLICY IF EXISTS company_branches_delete ON public.company_branches;
CREATE POLICY company_branches_select ON public.company_branches FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY company_branches_insert ON public.company_branches FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY company_branches_update ON public.company_branches FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY company_branches_delete ON public.company_branches FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 11. license_installations
ALTER TABLE public.license_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_installations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_installations_select ON public.license_installations;
DROP POLICY IF EXISTS license_installations_insert ON public.license_installations;
DROP POLICY IF EXISTS license_installations_update ON public.license_installations;
DROP POLICY IF EXISTS license_installations_delete ON public.license_installations;
CREATE POLICY license_installations_select ON public.license_installations FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_installations_insert ON public.license_installations FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_installations_update ON public.license_installations FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_installations_delete ON public.license_installations FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 12. license_domains
ALTER TABLE public.license_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_domains FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_domains_select ON public.license_domains;
DROP POLICY IF EXISTS license_domains_insert ON public.license_domains;
DROP POLICY IF EXISTS license_domains_update ON public.license_domains;
DROP POLICY IF EXISTS license_domains_delete ON public.license_domains;
CREATE POLICY license_domains_select ON public.license_domains FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_domains_insert ON public.license_domains FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_domains_update ON public.license_domains FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_domains_delete ON public.license_domains FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 13. license_history_events (append-only outside platform_owner/system_seed)
ALTER TABLE public.license_history_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_history_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_history_events_select ON public.license_history_events;
DROP POLICY IF EXISTS license_history_events_insert ON public.license_history_events;
DROP POLICY IF EXISTS license_history_events_update ON public.license_history_events;
DROP POLICY IF EXISTS license_history_events_delete ON public.license_history_events;
CREATE POLICY license_history_events_select ON public.license_history_events FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_history_events_insert ON public.license_history_events FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_history_events_update ON public.license_history_events FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY license_history_events_delete ON public.license_history_events FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 14. installation_update_logs
ALTER TABLE public.installation_update_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.installation_update_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS installation_update_logs_select ON public.installation_update_logs;
DROP POLICY IF EXISTS installation_update_logs_insert ON public.installation_update_logs;
DROP POLICY IF EXISTS installation_update_logs_update ON public.installation_update_logs;
DROP POLICY IF EXISTS installation_update_logs_delete ON public.installation_update_logs;
CREATE POLICY installation_update_logs_select ON public.installation_update_logs FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY installation_update_logs_insert ON public.installation_update_logs FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY installation_update_logs_update ON public.installation_update_logs FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY installation_update_logs_delete ON public.installation_update_logs FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 15. licensing_idempotency_keys
ALTER TABLE public.licensing_idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.licensing_idempotency_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS licensing_idempotency_keys_select ON public.licensing_idempotency_keys;
DROP POLICY IF EXISTS licensing_idempotency_keys_insert ON public.licensing_idempotency_keys;
DROP POLICY IF EXISTS licensing_idempotency_keys_update ON public.licensing_idempotency_keys;
DROP POLICY IF EXISTS licensing_idempotency_keys_delete ON public.licensing_idempotency_keys;
CREATE POLICY licensing_idempotency_keys_select ON public.licensing_idempotency_keys FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY licensing_idempotency_keys_insert ON public.licensing_idempotency_keys FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY licensing_idempotency_keys_update ON public.licensing_idempotency_keys FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY licensing_idempotency_keys_delete ON public.licensing_idempotency_keys FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 16. license_transfer_requests
ALTER TABLE public.license_transfer_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_transfer_requests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_transfer_requests_select ON public.license_transfer_requests;
DROP POLICY IF EXISTS license_transfer_requests_insert ON public.license_transfer_requests;
DROP POLICY IF EXISTS license_transfer_requests_update ON public.license_transfer_requests;
DROP POLICY IF EXISTS license_transfer_requests_delete ON public.license_transfer_requests;
CREATE POLICY license_transfer_requests_select ON public.license_transfer_requests FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_transfer_requests_insert ON public.license_transfer_requests FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_transfer_requests_update ON public.license_transfer_requests FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY license_transfer_requests_delete ON public.license_transfer_requests FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));

-- 17. license_validation_logs
ALTER TABLE public.license_validation_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_validation_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_validation_logs_select ON public.license_validation_logs;
DROP POLICY IF EXISTS license_validation_logs_insert ON public.license_validation_logs;
DROP POLICY IF EXISTS license_validation_logs_update ON public.license_validation_logs;
DROP POLICY IF EXISTS license_validation_logs_delete ON public.license_validation_logs;
CREATE POLICY license_validation_logs_select ON public.license_validation_logs FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_validation_logs_insert ON public.license_validation_logs FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed'));
CREATE POLICY license_validation_logs_update ON public.license_validation_logs FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY license_validation_logs_delete ON public.license_validation_logs FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- ============================================================================
-- C. PLATFORM-GLOBAL & CATALOG TABLES (6 Tables)
-- ============================================================================

-- 18. platform_identities
ALTER TABLE public.platform_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_identities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS platform_identities_select ON public.platform_identities;
DROP POLICY IF EXISTS platform_identities_insert ON public.platform_identities;
DROP POLICY IF EXISTS platform_identities_update ON public.platform_identities;
DROP POLICY IF EXISTS platform_identities_delete ON public.platform_identities;
CREATE POLICY platform_identities_select ON public.platform_identities FOR SELECT USING (samgrove_security.current_mode() IS NOT NULL);
CREATE POLICY platform_identities_insert ON public.platform_identities FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY platform_identities_update ON public.platform_identities FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY platform_identities_delete ON public.platform_identities FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 19. platform_modules
ALTER TABLE public.platform_modules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_modules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS platform_modules_select ON public.platform_modules;
DROP POLICY IF EXISTS platform_modules_insert ON public.platform_modules;
DROP POLICY IF EXISTS platform_modules_update ON public.platform_modules;
DROP POLICY IF EXISTS platform_modules_delete ON public.platform_modules;
CREATE POLICY platform_modules_select ON public.platform_modules FOR SELECT USING (samgrove_security.current_mode() IS NOT NULL);
CREATE POLICY platform_modules_insert ON public.platform_modules FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY platform_modules_update ON public.platform_modules FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY platform_modules_delete ON public.platform_modules FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 20. software_products
ALTER TABLE public.software_products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.software_products FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS software_products_select ON public.software_products;
DROP POLICY IF EXISTS software_products_insert ON public.software_products;
DROP POLICY IF EXISTS software_products_update ON public.software_products;
DROP POLICY IF EXISTS software_products_delete ON public.software_products;
CREATE POLICY software_products_select ON public.software_products FOR SELECT USING (samgrove_security.current_mode() IS NOT NULL);
CREATE POLICY software_products_insert ON public.software_products FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY software_products_update ON public.software_products FOR UPDATE
  USING (
    samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed')
    OR (
      samgrove_security.current_mode() = 'tenant_scoped'
      AND EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = samgrove_security.current_tenant_id() AND t.slug = 'samgrove-primary' AND t.tenant_type = 'primary')
    )
  )
  WITH CHECK (
    samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed')
    OR (
      samgrove_security.current_mode() = 'tenant_scoped'
      AND EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = samgrove_security.current_tenant_id() AND t.slug = 'samgrove-primary' AND t.tenant_type = 'primary')
    )
  );
CREATE POLICY software_products_delete ON public.software_products FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 21. license_plans
ALTER TABLE public.license_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.license_plans FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS license_plans_select ON public.license_plans;
DROP POLICY IF EXISTS license_plans_insert ON public.license_plans;
DROP POLICY IF EXISTS license_plans_update ON public.license_plans;
DROP POLICY IF EXISTS license_plans_delete ON public.license_plans;
CREATE POLICY license_plans_select ON public.license_plans FOR SELECT USING (samgrove_security.current_mode() IS NOT NULL);
CREATE POLICY license_plans_insert ON public.license_plans FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY license_plans_update ON public.license_plans FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY license_plans_delete ON public.license_plans FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 22. product_modules_catalog
ALTER TABLE public.product_modules_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.product_modules_catalog FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS product_modules_catalog_select ON public.product_modules_catalog;
DROP POLICY IF EXISTS product_modules_catalog_insert ON public.product_modules_catalog;
DROP POLICY IF EXISTS product_modules_catalog_update ON public.product_modules_catalog;
DROP POLICY IF EXISTS product_modules_catalog_delete ON public.product_modules_catalog;
CREATE POLICY product_modules_catalog_select ON public.product_modules_catalog FOR SELECT USING (samgrove_security.current_mode() IS NOT NULL);
CREATE POLICY product_modules_catalog_insert ON public.product_modules_catalog FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY product_modules_catalog_update ON public.product_modules_catalog FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY product_modules_catalog_delete ON public.product_modules_catalog FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 23. software_releases
ALTER TABLE public.software_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.software_releases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS software_releases_select ON public.software_releases;
DROP POLICY IF EXISTS software_releases_insert ON public.software_releases;
DROP POLICY IF EXISTS software_releases_update ON public.software_releases;
DROP POLICY IF EXISTS software_releases_delete ON public.software_releases;
CREATE POLICY software_releases_select ON public.software_releases FOR SELECT USING (
  samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'licensing_runtime', 'system_seed')
  OR (samgrove_security.current_mode() IS NOT NULL AND approval_status = 'approved')
);
CREATE POLICY software_releases_insert ON public.software_releases FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY software_releases_update ON public.software_releases FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'system_seed'));
CREATE POLICY software_releases_delete ON public.software_releases FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- ============================================================================
-- D. USER & RBAC METADATA TABLES (4 Tables)
-- ============================================================================

-- 24. users (direct writes blocked for runtime role via 0002; writes happen only via sync_authenticated_user SECURITY DEFINER)
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS users_select ON public.users;
DROP POLICY IF EXISTS users_insert ON public.users;
DROP POLICY IF EXISTS users_update ON public.users;
DROP POLICY IF EXISTS users_delete ON public.users;
CREATE POLICY users_select ON public.users FOR SELECT USING (
  samgrove_security._in_gatekeeper('authorize')
  OR samgrove_security._in_gatekeeper('sync_user')
  OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  OR (samgrove_security.current_mode() IN ('auth_lookup', 'tenant_scoped') AND uid = samgrove_security.current_user_uid())
);
CREATE POLICY users_insert ON public.users FOR INSERT WITH CHECK (
  samgrove_security._in_gatekeeper('sync_user')
  OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
);
CREATE POLICY users_update ON public.users FOR UPDATE
  USING (
    samgrove_security._in_gatekeeper('sync_user')
    OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  )
  WITH CHECK (
    samgrove_security._in_gatekeeper('sync_user')
    OR samgrove_security.current_mode() IN ('platform_owner', 'system_seed')
  );
CREATE POLICY users_delete ON public.users FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 25. roles
ALTER TABLE public.roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.roles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS roles_select ON public.roles;
DROP POLICY IF EXISTS roles_insert ON public.roles;
DROP POLICY IF EXISTS roles_update ON public.roles;
DROP POLICY IF EXISTS roles_delete ON public.roles;
CREATE POLICY roles_select ON public.roles FOR SELECT USING (
  samgrove_security._in_gatekeeper('authorize')
  OR samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed')
);
CREATE POLICY roles_insert ON public.roles FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY roles_update ON public.roles FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY roles_delete ON public.roles FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 26. permissions
ALTER TABLE public.permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.permissions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS permissions_select ON public.permissions;
DROP POLICY IF EXISTS permissions_insert ON public.permissions;
DROP POLICY IF EXISTS permissions_update ON public.permissions;
DROP POLICY IF EXISTS permissions_delete ON public.permissions;
CREATE POLICY permissions_select ON public.permissions FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed'));
CREATE POLICY permissions_insert ON public.permissions FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY permissions_update ON public.permissions FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY permissions_delete ON public.permissions FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));

-- 27. role_permissions
ALTER TABLE public.role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.role_permissions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS role_permissions_select ON public.role_permissions;
DROP POLICY IF EXISTS role_permissions_insert ON public.role_permissions;
DROP POLICY IF EXISTS role_permissions_update ON public.role_permissions;
DROP POLICY IF EXISTS role_permissions_delete ON public.role_permissions;
CREATE POLICY role_permissions_select ON public.role_permissions FOR SELECT USING (samgrove_security.current_mode() IN ('platform_owner', 'licensing_authority', 'tenant_scoped', 'auth_lookup', 'system_seed'));
CREATE POLICY role_permissions_insert ON public.role_permissions FOR INSERT WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY role_permissions_update ON public.role_permissions FOR UPDATE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed')) WITH CHECK (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
CREATE POLICY role_permissions_delete ON public.role_permissions FOR DELETE USING (samgrove_security.current_mode() IN ('platform_owner', 'system_seed'));
