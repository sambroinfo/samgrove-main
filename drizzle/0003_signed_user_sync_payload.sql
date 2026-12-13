-- SAMGROVE signed user-sync payload integrity hardening.
-- Apply after 0001_rls_policies.sql and 0002_least_privilege_runtime_role.sql.
-- The signature now binds every mutable user field accepted by the SECURITY DEFINER RPC.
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

  v_canonical :=
    'sync_user|' ||
    pg_catalog.octet_length(pg_catalog.convert_to(p_uid, 'UTF8'))::text || ':' || p_uid || '|' ||
    pg_catalog.octet_length(pg_catalog.convert_to(p_email, 'UTF8'))::text || ':' || p_email || '|' ||
    pg_catalog.octet_length(pg_catalog.convert_to(COALESCE(p_display_name, ''), 'UTF8'))::text || ':' || COALESCE(p_display_name, '') || '|' ||
    CASE WHEN p_grant_owner THEN 'true' ELSE 'false' END || '|' ||
    p_issued_at_epoch::text || '|' || p_nonce;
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
