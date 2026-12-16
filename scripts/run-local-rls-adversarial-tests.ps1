[CmdletBinding()]
param(
  [string]$DatabaseName = 'samgrove_rls_rehearsal_20261214',
  [string]$HostName = '127.0.0.1',
  [int]$Port = 5432
)

$ErrorActionPreference = 'Stop'
if (-not $DatabaseName.StartsWith('samgrove_rls_rehearsal_', [StringComparison]::Ordinal)) {
  throw 'Refusing to run: database name must start with samgrove_rls_rehearsal_.'
}
if ($HostName -notin @('127.0.0.1', 'localhost', '::1')) {
  throw 'Refusing to run: only a loopback PostgreSQL host is permitted.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
if (-not (Test-Path -LiteralPath $psql)) { throw "PostgreSQL 17 psql was not found at: $psql" }
if (-not (Get-Command bun -ErrorAction SilentlyContinue)) { throw 'Bun is required.' }

$adminSecure = Read-Host 'Local PostgreSQL postgres password (hidden)' -AsSecureString
$adminPassword = [Net.NetworkCredential]::new('', $adminSecure).Password
$previousPgPassword = $env:PGPASSWORD
$previousRunFlag = $env:SAMGROVE_RUN_POSTGRES_INTEGRATION
$previousAppDbRunFlag = $env:SAMGROVE_RUN_APP_DB_TESTS
$previousLocalFlag = $env:SAMGROVE_RLS_TEST_LOCAL
$previousTestUrl = $env:SAMGROVE_RLS_TEST_DATABASE_URL
$previousCaPath = $env:SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH

try {
  $env:PGPASSWORD = $adminPassword
  $connectionArgs = @('-X', '-w', '-h', $HostName, '-p', "$Port", '-U', 'postgres', '-d', $DatabaseName, '-v', 'ON_ERROR_STOP=1')
  $preflightSql = @'
SELECT
  (SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE')::text || '|' ||
  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p') AND c.relrowsecurity AND c.relforcerowsecurity)::text || '|' ||
  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='samgrove_security' AND c.relkind IN ('r','p') AND c.relrowsecurity AND c.relforcerowsecurity)::text || '|' ||
  (SELECT count(*) FROM pg_policies WHERE schemaname='public' AND policyname LIKE 'samgrove_runtime_read_%')::text || '|' ||
  CASE WHEN to_regprocedure('samgrove_security.claim_tx_context_nonce(text,text,text,bigint,text,text)') IS NULL THEN '0' ELSE '1' END;
'@
  $preflightOutput = @(& $psql @connectionArgs -At -c $preflightSql)
  if ($LASTEXITCODE -ne 0) { throw 'Local PostgreSQL preflight failed; no tests were run.' }
  $preflight = ($preflightOutput | Select-Object -Last 1)
  if ([string]::IsNullOrWhiteSpace($preflight) -or $preflight.Trim() -ne '27|27|4|0|1') {
    throw "Local RLS baseline mismatch ($preflight). Expected 27 public FORCE-RLS tables, 4 private FORCE-RLS tables, zero broad runtime-read policies, and migration 0006 nonce claim (0007/0008 RLS policy reconciliation). No tests were run."
  }

  $escapedPassword = [Uri]::EscapeDataString($adminPassword)
  $escapedDatabase = [Uri]::EscapeDataString($DatabaseName)
  $env:SAMGROVE_RUN_POSTGRES_INTEGRATION = 'true'
  $env:SAMGROVE_RUN_APP_DB_TESTS = 'false'
  $env:SAMGROVE_RLS_TEST_LOCAL = 'true'
  $env:SAMGROVE_RLS_TEST_DATABASE_URL = ('postgresql://postgres:{0}@{1}:{2}/{3}' -f $escapedPassword, $HostName, $Port, $escapedDatabase)
  Remove-Item Env:SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH -ErrorAction SilentlyContinue

  Write-Host 'Loopback-only PostgreSQL adversarial RLS test enabled. No schema changes will be made.'
  Set-Location $repoRoot
  bun run test
  if ($LASTEXITCODE -ne 0) { throw 'Local PostgreSQL adversarial test suite failed.' }
  Write-Host 'PASS: local PostgreSQL adversarial security tests completed.'
}
finally {
  if ($null -eq $previousPgPassword) { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue } else { $env:PGPASSWORD = $previousPgPassword }
  if ($null -eq $previousRunFlag) { Remove-Item Env:SAMGROVE_RUN_POSTGRES_INTEGRATION -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RUN_POSTGRES_INTEGRATION = $previousRunFlag }
  if ($null -eq $previousAppDbRunFlag) { Remove-Item Env:SAMGROVE_RUN_APP_DB_TESTS -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RUN_APP_DB_TESTS = $previousAppDbRunFlag }
  if ($null -eq $previousLocalFlag) { Remove-Item Env:SAMGROVE_RLS_TEST_LOCAL -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RLS_TEST_LOCAL = $previousLocalFlag }
  if ($null -eq $previousTestUrl) { Remove-Item Env:SAMGROVE_RLS_TEST_DATABASE_URL -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RLS_TEST_DATABASE_URL = $previousTestUrl }
  if ($null -eq $previousCaPath) { Remove-Item Env:SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH -ErrorAction SilentlyContinue } else { $env:SAMGROVE_RLS_TEST_DATABASE_SSL_CA_PATH = $previousCaPath }
  $adminPassword = $null
  if ($null -ne $adminSecure) { $adminSecure.Dispose() }
}
