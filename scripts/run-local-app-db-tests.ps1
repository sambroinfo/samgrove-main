[CmdletBinding()]
param(
  [string]$DatabaseName = 'samgrove_rls_rehearsal_20261214',
  [string]$HostName = '127.0.0.1',
  [int]$Port = 5432
)

$ErrorActionPreference = 'Stop'
$databasePrefix = 'samgrove_rls_rehearsal_'
if (-not $DatabaseName.StartsWith($databasePrefix, [StringComparison]::Ordinal)) { throw "Refusing to run: database name must start with $databasePrefix" }
if ($HostName -notin @('127.0.0.1', 'localhost', '::1')) { throw 'Refusing to run: only a loopback PostgreSQL host is permitted.' }

$repoRoot = Split-Path -Parent $PSScriptRoot
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
if (-not (Test-Path -LiteralPath $psql)) { throw "PostgreSQL 17 psql was not found at: $psql" }
if (-not (Get-Command bun -ErrorAction SilentlyContinue)) { throw 'Bun is required.' }

$adminSecure = Read-Host 'Local PostgreSQL postgres password (hidden)' -AsSecureString
$runtimeSecure = Read-Host 'Set a NEW disposable samgrove_app_runtime password (hidden)' -AsSecureString
$adminPassword = [Net.NetworkCredential]::new('', $adminSecure).Password
$runtimePassword = [Net.NetworkCredential]::new('', $runtimeSecure).Password
if ($runtimePassword.Length -lt 16) { throw 'Runtime role password must be at least 16 characters.' }

$env:PGPASSWORD = $adminPassword
$env:SAMGROVE_LOCAL_RUNTIME_PASSWORD = $runtimePassword
$tempSql = Join-Path ([IO.Path]::GetTempPath()) ("samgrove-runtime-password-" + [guid]::NewGuid().ToString('N') + '.sql')
$secretSql = Join-Path ([IO.Path]::GetTempPath()) ("samgrove-rls-secret-" + [guid]::NewGuid().ToString('N') + '.sql')
$secretProvisioned = $false
$previousRlsEnforced = $env:SAMGROVE_RLS_ENFORCED
$previousRlsContextSecret = $env:SAMGROVE_RLS_CONTEXT_SECRET
$env:SAMGROVE_RUN_APP_DB_TESTS = 'true'

try {
  $connectionArgs = @('-X', '-w', '-h', $HostName, '-p', "$Port", '-U', 'postgres', '-d', $DatabaseName, '-v', 'ON_ERROR_STOP=1')
  $preflightSql = @"
SELECT
  (SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE')::text || '|' ||
  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p') AND c.relrowsecurity AND c.relforcerowsecurity)::text || '|' ||
  CASE WHEN to_regprocedure('samgrove_security.authorize_tx_context(text,text,text,bigint,text,text)') IS NULL THEN '0' ELSE '1' END || '|' ||
  CASE WHEN to_regprocedure('samgrove_security.sync_authenticated_user(text,text,text,boolean,bigint,text,text)') IS NULL THEN '0' ELSE '1' END || '|' ||
  CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname='samgrove_security_owner') AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname='samgrove_app_runtime') THEN '1' ELSE '0' END || '|' ||
  (SELECT count(*) FROM samgrove_security.signing_secrets)::text;
"@
  $preflightOutput = @(& $psql @connectionArgs -At -c $preflightSql)
  $preflightExitCode = $LASTEXITCODE
  if ($preflightExitCode -ne 0) { throw 'Local database preflight query failed; no migrations were applied.' }
  $preflight = ($preflightOutput | Select-Object -Last 1)
  if ([string]::IsNullOrWhiteSpace($preflight)) { throw 'Local database preflight returned no result; no migrations were applied.' }
  $preflight = $preflight.Trim()
  if ($preflight -ne '27|27|1|1|1|0') { throw "Local baseline mismatch ($preflight). Expected 27 tables, 27 FORCE-RLS tables, required functions/roles, and no pre-existing signing secret. No migrations applied." }

  Write-Host 'Baseline verified.'
  foreach ($migration in @('0002_least_privilege_runtime_role.sql','0003_signed_user_sync_payload.sql','0004_auth_sync_autocommit_hardening.sql','0005_tx_context_timestamp_validation.sql','0006_tx_context_nonce_autocommit.sql')) {
    $migrationPath = Join-Path $repoRoot "drizzle\$migration"
    Write-Host "Applying local-only migration $migration ..."
    & $psql @connectionArgs -f $migrationPath
    if ($LASTEXITCODE -ne 0) { throw "Migration failed: $migration. Stop and inspect the local database." }
  }

  @'
\getenv runtime_password SAMGROVE_LOCAL_RUNTIME_PASSWORD
ALTER ROLE samgrove_app_runtime WITH PASSWORD :'runtime_password';
'@ | Set-Content -LiteralPath $tempSql -Encoding ASCII
  & $psql @connectionArgs -f $tempSql
  if ($LASTEXITCODE -ne 0) { throw 'Could not set local runtime-role password.' }

  $assertSql = @'
DO $body$
BEGIN
  IF (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE n.nspname='samgrove_security'
        AND p.proname IN ('authorize_tx_context','sync_authenticated_user','claim_tx_context_nonce')
        AND pg_get_userbyid(p.proowner)='samgrove_security_owner'
        AND p.prosecdef AND p.proconfig @> ARRAY['search_path=pg_catalog']) <> 3 THEN
    RAISE EXCEPTION 'Hardened function owner/search_path assertion failed';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='samgrove_app_runtime' AND (rolsuper OR rolbypassrls OR NOT rolcanlogin)) THEN
    RAISE EXCEPTION 'Runtime role attributes are unsafe';
  END IF;
  IF NOT has_function_privilege('samgrove_app_runtime','samgrove_security.claim_tx_context_nonce(text,text,text,bigint,text,text)','EXECUTE') THEN
    RAISE EXCEPTION 'Runtime nonce claim EXECUTE grant missing';
  END IF;
END
$body$;
'@
  & $psql @connectionArgs -c $assertSql
  if ($LASTEXITCODE -ne 0) { throw 'Post-migration security assertions failed.' }

  # Provision a one-run random secret only in this disposable loopback database.
  $secretBytes = New-Object byte[] 48
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($secretBytes) } finally { $rng.Dispose() }
  $rlsSecret = [Convert]::ToBase64String($secretBytes)
  $env:SAMGROVE_LOCAL_RLS_SECRET = $rlsSecret
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $rlsSecret
  $env:SAMGROVE_RLS_ENFORCED = 'true'
  @'
\getenv rls_secret SAMGROVE_LOCAL_RLS_SECRET
INSERT INTO samgrove_security.signing_secrets (id, hmac_secret, rotated_at)
VALUES (1, :'rls_secret', clock_timestamp());
'@ | Set-Content -LiteralPath $secretSql -Encoding ASCII
  & $psql @connectionArgs -f $secretSql
  if ($LASTEXITCODE -ne 0) { throw 'Could not provision the temporary local RLS signing secret.' }
  $secretProvisioned = $true
  $secretBytes = $null
  $rlsSecret = $null

  $runtimeEscaped = [Uri]::EscapeDataString($runtimePassword)
  $adminEscaped = [Uri]::EscapeDataString($adminPassword)
  $dbEscaped = [Uri]::EscapeDataString($DatabaseName)
  $env:SAMGROVE_APP_TEST_RUNTIME_DATABASE_URL = ('postgresql://samgrove_app_runtime:{0}@{1}:{2}/{3}' -f $runtimeEscaped,$HostName,$Port,$dbEscaped)
  $env:SAMGROVE_APP_TEST_FIXTURE_DATABASE_URL = ('postgresql://postgres:{0}@{1}:{2}/{3}' -f $adminEscaped,$HostName,$Port,$dbEscaped)

  Write-Host 'Running tests with local PostgreSQL integration enabled...'
  Set-Location $repoRoot
  bun run test
  if ($LASTEXITCODE -ne 0) { throw 'Test suite failed. Changes remain limited to this disposable local database.' }
  Write-Host 'PASS: local app database integration tests completed.'
}
finally {
  if ($secretProvisioned -and (Test-Path -LiteralPath $secretSql)) {
    try {
      @'
\getenv rls_secret SAMGROVE_LOCAL_RLS_SECRET
DELETE FROM samgrove_security.signing_secrets
WHERE id = 1 AND hmac_secret = :'rls_secret';
'@ | Set-Content -LiteralPath $secretSql -Encoding ASCII
      & $psql @connectionArgs -f $secretSql
      if ($LASTEXITCODE -ne 0) { Write-Warning 'Temporary RLS secret cleanup failed; inspect only the disposable local rehearsal database.' }
    } catch {
      Write-Warning 'Temporary RLS secret cleanup encountered an error in the disposable local rehearsal database.'
    }
  }
  Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  Remove-Item Env:SAMGROVE_LOCAL_RUNTIME_PASSWORD -ErrorAction SilentlyContinue
  Remove-Item Env:SAMGROVE_LOCAL_RLS_SECRET -ErrorAction SilentlyContinue
  if ($null -eq $previousRlsEnforced) { Remove-Item Env:SAMGROVE_RLS_ENFORCED -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RLS_ENFORCED = $previousRlsEnforced }
  if ($null -eq $previousRlsContextSecret) { Remove-Item Env:SAMGROVE_RLS_CONTEXT_SECRET -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RLS_CONTEXT_SECRET = $previousRlsContextSecret }
  Remove-Item Env:SAMGROVE_RUN_APP_DB_TESTS -ErrorAction SilentlyContinue
  Remove-Item Env:SAMGROVE_APP_TEST_RUNTIME_DATABASE_URL -ErrorAction SilentlyContinue
  Remove-Item Env:SAMGROVE_APP_TEST_FIXTURE_DATABASE_URL -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $tempSql) { Remove-Item -LiteralPath $tempSql -Force }
  if (Test-Path -LiteralPath $secretSql) { Remove-Item -LiteralPath $secretSql -Force }
  $adminPassword = $null
  $runtimePassword = $null
  if ($null -ne $adminSecure) { $adminSecure.Dispose() }
  if ($null -ne $runtimeSecure) { $runtimeSecure.Dispose() }
}
