-- Local-only disposable DB rehearsal.
-- Prerequisite: apply drizzle/0000_baseline_schema.sql, 0001_rls_policies.sql,
-- and 0003_signed_user_sync.sql to a fresh disposable local database first.
-- This script applies later hardening migrations inside a transaction and rolls back.
\set ON_ERROR_STOP on
BEGIN;
\echo === APPLY 0002 LEAST PRIVILEGE / OWNER TRANSFER ===
\i drizzle/0002_least_privilege_runtime_role.sql
\echo === APPLY 0004 AUTH SYNC HARDENING ===
\i drizzle/0004_auth_sync_autocommit_hardening.sql
\echo === APPLY 0005 TX CONTEXT TIMESTAMP HARDENING ===
\i drizzle/0005_tx_context_timestamp_validation.sql
\echo === APPLY 0006 TX CONTEXT NONCE AUTOCOMMIT HARDENING ===
\i drizzle/0006_tx_context_nonce_autocommit.sql

\echo === 27 TABLE RLS / FORCE RLS ASSERTIONS ===
DO $test$
DECLARE
  v_table_count integer;
  v_unprotected_count integer;
BEGIN
  SELECT count(*) INTO v_table_count
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind IN ('r','p');
  IF v_table_count <> 27 THEN
    RAISE EXCEPTION 'FAIL: expected 27 public tables, found %', v_table_count;
  END IF;
  SELECT count(*) INTO v_unprotected_count
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind IN ('r','p')
    AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity);
  IF v_unprotected_count <> 0 THEN
    RAISE EXCEPTION 'FAIL: % public tables lack ENABLE+FORCE ROW LEVEL SECURITY', v_unprotected_count;
  END IF;
END $test$;

\echo === ROLE SECURITY ASSERTIONS ===
DO $test$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='samgrove_security_owner' AND rolcanlogin=false AND rolsuper=false AND rolbypassrls=true) THEN
    RAISE EXCEPTION 'FAIL: security owner role attributes incorrect';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='samgrove_app_runtime' AND rolcanlogin=true AND rolsuper=false AND rolbypassrls=false) THEN
    RAISE EXCEPTION 'FAIL: runtime role attributes incorrect';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname='samgrove_app_runtime' AND r.rolname IN ('samgrove_security_owner','pg_read_all_data','pg_write_all_data','service_role')) THEN
    RAISE EXCEPTION 'FAIL: runtime has elevated role membership';
  END IF;
END $test$;

\echo === FUNCTION OWNER / SECURITY / SEARCH_PATH ASSERTIONS ===
DO $test$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='samgrove_security'
      AND p.proname IN ('authorize_tx_context','sync_authenticated_user','claim_tx_context_nonce')
      AND (pg_get_userbyid(p.proowner) <> 'samgrove_security_owner' OR NOT p.prosecdef OR p.proconfig IS NULL OR NOT ('search_path=pg_catalog' = ANY(p.proconfig)))
  ) THEN RAISE EXCEPTION 'FAIL: hardened function owner/SECURITY DEFINER/search_path assertion failed'; END IF;
  IF (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='samgrove_security'
        AND p.proname IN ('authorize_tx_context','sync_authenticated_user','claim_tx_context_nonce')) <> 3 THEN
    RAISE EXCEPTION 'FAIL: expected all three hardened functions';
  END IF;
END $test$;
SELECT n.nspname, p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS security_definer, p.proconfig
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
WHERE n.nspname='samgrove_security'
  AND p.proname IN ('authorize_tx_context','sync_authenticated_user','claim_tx_context_nonce')
ORDER BY p.proname;

\echo === EXECUTE ACL ASSERTIONS ===
DO $test$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='samgrove_security'
      AND p.proname IN ('authorize_tx_context','sync_authenticated_user','claim_tx_context_nonce')
      AND (EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
           OR NOT has_function_privilege('samgrove_app_runtime',p.oid,'EXECUTE'))
  ) THEN RAISE EXCEPTION 'FAIL: function EXECUTE ACL incorrect'; END IF;
END $test$;
SELECT p.proname,
       EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute,
       has_function_privilege('samgrove_app_runtime',p.oid,'EXECUTE') AS runtime_execute
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
WHERE n.nspname='samgrove_security'
  AND p.proname IN ('authorize_tx_context','sync_authenticated_user','claim_tx_context_nonce')
ORDER BY p.proname;

\echo === NULL / MALFORMED INPUT GUARDS ===
DO $test$ BEGIN
  BEGIN
    PERFORM samgrove_security.authorize_tx_context(NULL,NULL,'test-user',NULL,NULL,NULL);
    RAISE EXCEPTION 'FAIL: NULL mode accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM samgrove_security.authorize_tx_context('tenant_scoped',NULL,'test-user',NULL,repeat('a',32),repeat('b',64));
    RAISE EXCEPTION 'FAIL: NULL timestamp accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM samgrove_security.authorize_tx_context('tenant_scoped',NULL,'test-user',extract(epoch from clock_timestamp())::bigint,'BAD',repeat('b',64));
    RAISE EXCEPTION 'FAIL: malformed nonce accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM samgrove_security.claim_tx_context_nonce(NULL,NULL,'test-user',NULL,NULL,NULL);
    RAISE EXCEPTION 'FAIL: nonce claimer accepted NULL mode';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM samgrove_security.claim_tx_context_nonce('tenant_scoped',NULL,'test-user',extract(epoch from clock_timestamp())::bigint,'BAD',repeat('b',64));
    RAISE EXCEPTION 'FAIL: nonce claimer accepted malformed nonce';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM * FROM samgrove_security.sync_authenticated_user('test-user','test@example.invalid',NULL,NULL,extract(epoch from clock_timestamp())::bigint,repeat('a',32),repeat('b',64));
    RAISE EXCEPTION 'FAIL: NULL grant_owner accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM * FROM samgrove_security.sync_authenticated_user('test-user','test@example.invalid',NULL,false,NULL,repeat('a',32),repeat('b',64));
    RAISE EXCEPTION 'FAIL: NULL user-sync timestamp accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END $test$;

ROLLBACK;
\echo === PASS: 0002/0004/0005/0006 security, 27-table RLS, owner and ACL rehearsal rolled back ===
