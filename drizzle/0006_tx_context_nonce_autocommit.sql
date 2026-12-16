-- SAMGROVE transaction-context nonce autocommit hardening.
-- Claims each signed context nonce in a standalone committed statement before the
-- protected application transaction. Rollback of business work cannot restore a nonce.

-- Standalone, autocommit replay-protection claim for signed transaction contexts.
-- The application calls this RPC through pool.query before opening the protected transaction.
CREATE OR REPLACE FUNCTION samgrove_security.claim_tx_context_nonce(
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
BEGIN
  IF p_mode IS NULL OR p_mode NOT IN (
    'tenant_scoped', 'platform_owner', 'licensing_authority', 'licensing_runtime',
    'auth_lookup', 'public_inquiry', 'public_catalog', 'system_seed'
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
  DELETE FROM samgrove_security.used_nonces
  WHERE expires_at < pg_catalog.clock_timestamp();
  BEGIN
    INSERT INTO samgrove_security.used_nonces (nonce, expires_at)
    VALUES (p_nonce, pg_catalog.clock_timestamp() + interval '120 seconds');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'Replayed RLS context nonce rejected' USING ERRCODE = '42501';
  END;
END;
$$;
REVOKE ALL ON FUNCTION samgrove_security.claim_tx_context_nonce(text, text, text, bigint, text, text)
  FROM PUBLIC, anon, authenticated, service_role, samgrove_app_runtime;

-- Transfer the new SECURITY DEFINER function to the narrowly privileged owner.
GRANT CREATE ON SCHEMA samgrove_security TO samgrove_security_owner;
ALTER FUNCTION samgrove_security.claim_tx_context_nonce(text, text, text, bigint, text, text)
  OWNER TO samgrove_security_owner;
REVOKE CREATE ON SCHEMA samgrove_security FROM samgrove_security_owner;
GRANT EXECUTE ON FUNCTION samgrove_security.claim_tx_context_nonce(text, text, text, bigint, text, text)
  TO samgrove_app_runtime;

-- Replace the transaction gatekeeper: it now requires the prior committed claim
-- rather than inserting the nonce into the transaction that may later roll back.
-- SAMGROVE signed transaction-context proof validation hardening.
-- Apply after 0004_auth_sync_autocommit_hardening.sql.
-- This preserves the existing SECURITY DEFINER owner and grants while closing
-- NULL mode/timestamp and unsafe bigint-subtraction validation edge cases.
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

  -- The one-time nonce claim is committed before the protected transaction.
  IF NOT EXISTS (
    SELECT 1 FROM samgrove_security.used_nonces
    WHERE nonce = p_nonce AND expires_at >= pg_catalog.clock_timestamp()
  ) THEN
    RAISE EXCEPTION 'RLS context nonce was not claimed or has expired' USING ERRCODE = '42501';
  END IF;

  IF p_tenant_id IS NOT NULL AND pg_catalog.btrim(p_tenant_id) <> '' THEN
    IF p_tenant_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
      RAISE EXCEPTION 'Invalid tenant UUID in RLS context' USING ERRCODE = '42501';
    END IF;
    v_tenant_uuid := p_tenant_id::uuid;
  END IF;

  v_xid := pg_catalog.pg_current_xact_id();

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
    ELSIF p_mode = 'system_seed' THEN
      -- Bootstrap writes are restricted to a database migration/admin login.
      -- The normal application runtime role is never a member of this owner role.
      SELECT pg_catalog.pg_has_role(session_user, 'samgrove_security_owner', 'MEMBER')
        INTO v_authorized;
      IF NOT v_authorized THEN
        RAISE EXCEPTION 'DB identity verification failed for system_seed' USING ERRCODE = '42501';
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
