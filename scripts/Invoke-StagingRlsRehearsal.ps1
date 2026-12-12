<#
.SYNOPSIS
  SAMGROVE PostgreSQL RLS Staging Rehearsal & Verification Runner (Windows PowerShell 5.1).

.DESCRIPTION
  Executes the complete disposable `samgrove_rls_staging` rehearsal inside a single
  outer `try { ... } finally { ... }` lifecycle boundary:
    - Starts an isolated loopback-only `cloud-sql-proxy` instance (tracked by PID).
    - Inspects server logging/auditing flags BEFORE provisioning any secrets.
    - Enforces atomic `current_database() = 'samgrove_rls_staging'` SQL assertions
      before every migration and rollback script via `\i`.
    - Provisions the HMAC signing secret via parameterized Node `pg` (`$1`) and
      assigns `samgrove_app_runtime` password via client-side SCRAM-SHA-256 verifier.
    - Runs all 8 direct `samgrove_app_runtime` security checks + E2E smoke test.
    - Runs ordered rollback (`0002_down` -> lockout check -> `0001_down`).
    - On any failure, preserves `samgrove_rls_staging` for diagnostics while
      guaranteeing global cleanup of secrets, `SecureString`, env vars, proxy PID,
      temp files, and PowerShell history -- explicitly reporting any cleanup error.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-StagingRlsRehearsal.ps1 `
    -InstanceConnectionName "my-nonprod-project:asia-southeast1:samgrove-staging" `
    -AllowLoggedStagingSecrets:$false `
    -DropDatabaseOnSuccess
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]+$')]
  [string]$InstanceConnectionName,

  [ValidateRange(1024, 65535)]
  [int]$Port = 5432,

  [string]$PlatformOwnerEmail = "susamim.ss@gmail.com",

  [switch]$DropDatabaseOnSuccess,

  # Only pass if you have explicitly verified the target is an isolated non-production
  # instance with acceptable log retention and ephemeral staging-only secrets.
  [switch]$AllowLoggedStagingSecrets
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path "drizzle\0000_baseline_schema.sql")) {
  throw "ABORT: Run this script from the repository root (drizzle\0000_baseline_schema.sql not found)."
}
if (-not (Test-Path "scripts\staging-rls-provision.mjs")) {
  throw "ABORT: Missing helper script scripts\staging-rls-provision.mjs."
}

# UTF-8 without BOM for piped stdin to psql.exe / node / tsx
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

# Disable persistent PSReadLine disk history for this session
if (Get-Module -Name PSReadLine) {
  $psrlCmd = Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue
  if ($psrlCmd -and $psrlCmd.Parameters.ContainsKey("HistorySaveStyle")) {
    Set-PSReadLineOption -HistorySaveStyle SaveNothing
  } else {
    Write-Warning "Older PSReadLine detected; avoid pasting literal secrets into interactive prompts."
  }
}

function Invoke-NativeSafe {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][string]$StdinText = $null,
    [switch]$SuppressStderr,
    [switch]$DiscardOutput
  )
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    if ($null -ne $StdinText) {
      if ($DiscardOutput) {
        if ($SuppressStderr) { $StdinText | & $FilePath @ArgumentList 2>$null | Out-Null }
        else { $StdinText | & $FilePath @ArgumentList | Out-Null }
        $rawOut = @()
      } elseif ($SuppressStderr) {
        $rawOut = @($StdinText | & $FilePath @ArgumentList 2>$null)
      } else {
        $rawOut = @($StdinText | & $FilePath @ArgumentList)
      }
    } else {
      if ($DiscardOutput) {
        if ($SuppressStderr) { & $FilePath @ArgumentList 2>$null | Out-Null }
        else { & $FilePath @ArgumentList | Out-Null }
        $rawOut = @()
      } elseif ($SuppressStderr) {
        $rawOut = @(& $FilePath @ArgumentList 2>$null)
      } else {
        $rawOut = @(& $FilePath @ArgumentList)
      }
    }
    $exitCode = $LASTEXITCODE
    return @{
      ExitCode = $exitCode
      Output   = @($rawOut | Where-Object { $null -ne $_ })
    }
  } finally {
    $ErrorActionPreference = $prevEap
  }
}

function Set-PgPasswordFromSecureString {
  param([Parameter(Mandatory = $true)][System.Security.SecureString]$SecureValue)
  $bstr = [IntPtr]::Zero
  try {
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureValue)
    $env:PGPASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
  } finally {
    if ($bstr -ne [IntPtr]::Zero) {
      [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
      $bstr = [IntPtr]::Zero
    }
  }
}

function Assert-LoopbackTarget {
  if ($env:PGHOST -ne "127.0.0.1" -and $env:PGHOST -ne "localhost") {
    throw "ABORT: PGHOST must be loopback (127.0.0.1 or localhost), got '$($env:PGHOST)'."
  }
}

function Invoke-StagingSqlFile {
  param([Parameter(Mandatory = $true)][string]$SqlRelativePath)
  Assert-LoopbackTarget
  if (-not (Test-Path $SqlRelativePath)) {
    throw "ABORT: SQL script not found: $SqlRelativePath"
  }
  $psqlPath = $SqlRelativePath -replace '\\', '/'
  $sqlBody = @"
DO `$`$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END `$`$;
\i $psqlPath
"@
  $res = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlBody
  $res.Output | ForEach-Object { Write-Host $_ }
  if ($res.ExitCode -ne 0) {
    throw "SQL file execution failed for $SqlRelativePath (exit code $($res.ExitCode))."
  }
}

function Invoke-NegativePsqlCheck {
  param(
    [Parameter(Mandatory = $true)][string]$SqlInput,
    [Parameter(Mandatory = $true)][string]$Description,
    [string]$User = "samgrove_app_runtime"
  )
  Assert-LoopbackTarget
  Write-Host "Running denied check: $Description" -ForegroundColor Cyan
  $res = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", $User, "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $SqlInput
  $res.Output | ForEach-Object { Write-Host $_ }
  if ($res.ExitCode -eq 0) {
    throw "SECURITY FAILURE: Statement unexpectedly succeeded ($Description)."
  }
}

# Pre-flight non-production instance name check & tool verification
$connParts = $InstanceConnectionName -split ':'
if ($connParts[0] -match '(^|-)(prod|production)($|-)' -or $connParts[2] -match '(^|-)(prod|production)($|-)') {
  throw "ABORT: InstanceConnectionName indicates production ('$InstanceConnectionName')."
}
if (Test-Path "Env:SAMGROVE_RLS_ENFORCED") {
  $preRls = "$((Get-Item Env:SAMGROVE_RLS_ENFORCED).Value)"
  if (-not [string]::IsNullOrEmpty($preRls)) {
    if ([string]::IsNullOrWhiteSpace($preRls) -or ($preRls.Trim().ToLowerInvariant() -notin @("false", "0", "no", "off"))) {
      throw "ABORT: SAMGROVE_RLS_ENFORCED is pre-set in environment; clear or run Test-StagingRlsPreflight.ps1 first."
    }
  }
}

foreach ($tool in @("node", "npm", "psql", "gcloud")) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    throw "ABORT: Required tool '$tool' not found on PATH."
  }
}
$tsxCli = Join-Path (Get-Location).Path "node_modules\tsx\dist\cli.mjs"
if (-not (Test-Path -LiteralPath $tsxCli -PathType Leaf)) {
  throw "ABORT: Local TSX entry point node_modules\tsx\dist\cli.mjs is missing; run 'bun install --frozen-lockfile' first."
}
$tsxCheck = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxCli, "--version")
if ($tsxCheck.ExitCode -ne 0) {
  throw "ABORT: Direct Node execution of the local TSX entry point failed."
}
$proxyCmd = Get-Command cloud-sql-proxy, cloud-sql-proxy.exe, cloud_sql_proxy.exe -ErrorAction SilentlyContinue | Select-Object -First 1
$proxyExe = if ($proxyCmd) {
  $proxyCmd.Source
} elseif (Test-Path ".\cloud-sql-proxy.exe") {
  (Resolve-Path ".\cloud-sql-proxy.exe").Path
} else {
  throw "ABORT: cloud-sql-proxy.exe not found on PATH or in repository root."
}

if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
  $existingListener = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
  if ($existingListener.Count -gt 0) {
    throw "ABORT: Local port $Port is already listening (PID $($existingListener[0].OwningProcess)). Stop the local listener or choose a different -Port."
  }
} else {
  $activeListeners = @([System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq $Port })
  if ($activeListeners.Count -gt 0) {
    throw "ABORT: Loopback port $Port is already listening. Stop the local listener or choose a different -Port."
  }
}

# Capture original PG* variables so finally restores user environment accurately
$trackedOriginalEnvVars = @("PGHOST", "PGPORT", "PGPASSWORD")
$originalEnvState = @{}
foreach ($varName in $trackedOriginalEnvVars) {
  $envItemPath = "Env:$varName"
  if (Test-Path $envItemPath) {
    $originalEnvState[$varName] = @{
      Existed = $true
      Value   = (Get-Item -Path $envItemPath).Value
    }
  } else {
    $originalEnvState[$varName] = @{
      Existed = $false
      Value   = $null
    }
  }
}

# Global lifecycle tracking variables for outer try/finally
$proxyProc = $null
$AdminSecure = $null
$tempFiles = New-Object System.Collections.Generic.List[string]
$cleanupFailures = New-Object System.Collections.Generic.List[string]
$rehearsalSucceeded = $false
$proxyErrLog = $null

try {
  # ---------------------------------------------------------------------------
  # 1. Verify gcloud ADC and launch isolated loopback Cloud SQL Auth Proxy
  # ---------------------------------------------------------------------------
  $adcCheck = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @("auth", "application-default", "print-access-token") -SuppressStderr -DiscardOutput
  if ($adcCheck.ExitCode -ne 0) {
    throw "ABORT: Google Cloud ADC token missing or expired. Run 'gcloud auth application-default login' first."
  }

  $runSuffix = "{0}_{1}" -f $PID, ([guid]::NewGuid().ToString("N").Substring(0, 8))
  $tempRoot = if ([string]::IsNullOrWhiteSpace($env:TEMP)) { [System.IO.Path]::GetTempPath() } else { $env:TEMP }
  $proxyOutLog = Join-Path $tempRoot "samgrove_proxy_out_${runSuffix}.log"
  $proxyErrLog = Join-Path $tempRoot "samgrove_proxy_err_${runSuffix}.log"
  $tempFiles.Add($proxyOutLog)
  $tempFiles.Add($proxyErrLog)

  Write-Host "Starting loopback-only Cloud SQL Auth Proxy on 127.0.0.1:$Port..." -ForegroundColor Cyan
  $proxyProc = Start-Process -FilePath $proxyExe `
    -ArgumentList @($InstanceConnectionName, "--address", "127.0.0.1", "--port", "$Port") `
    -RedirectStandardOutput $proxyOutLog `
    -RedirectStandardError $proxyErrLog `
    -PassThru `
    -NoNewWindow

  $proxyReady = $false
  for ($attempt = 0; $attempt -lt 50; $attempt++) {
    $proxyProc.Refresh()
    if ($proxyProc.HasExited) {
      throw "ABORT: cloud-sql-proxy exited early with code $($proxyProc.ExitCode)."
    }
    $tcp = $null
    try {
      $tcp = New-Object System.Net.Sockets.TcpClient
      $tcp.Connect("127.0.0.1", $Port)
      $proxyReady = $true
      break
    } catch {
      Start-Sleep -Milliseconds 300
    } finally {
      if ($tcp) { $tcp.Dispose() }
    }
  }
  if (-not $proxyReady) {
    throw "ABORT: Timed out waiting for Cloud SQL Auth Proxy on 127.0.0.1:$Port."
  }
  Write-Host "Cloud SQL Auth Proxy ready (PID $($proxyProc.Id))." -ForegroundColor Green

  # ---------------------------------------------------------------------------
  # 2. Capture ai_studio_admin password securely & inspect server logging flags
  # ---------------------------------------------------------------------------
  $env:PGHOST = "127.0.0.1"
  $env:PGPORT = "$Port"
  $AdminSecure = Read-Host -Prompt "Enter ai_studio_admin password (hidden)" -AsSecureString
  if ($null -eq $AdminSecure -or $AdminSecure.Length -eq 0) {
    throw "ABORT: Empty ai_studio_admin password provided."
  }
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure

  $sqlAdminCheck = @'
SELECT current_user, current_database(), version();
SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole
FROM pg_roles
WHERE rolname IN ('ai_studio_admin', 'ai_studio_app_user', 'samgrove_app_runtime');
'@
  $adminConnRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlAdminCheck
  $adminConnRes.Output | ForEach-Object { Write-Host $_ }
  if ($adminConnRes.ExitCode -ne 0) { throw "Admin connectivity verification failed." }

  Write-Host "Inspecting Cloud SQL logging, audit, and query-statistics configuration..." -ForegroundColor Cyan
  $sqlLoggingFlags = @'
SELECT name || '=' || setting
FROM pg_settings
WHERE name IN (
  'log_statement',
  'log_min_duration_statement',
  'log_min_duration_sample',
  'log_statement_sample_rate',
  'log_min_error_statement',
  'log_error_verbosity',
  'log_parameter_max_length',
  'log_parameter_max_length_on_error',
  'cloudsql.enable_pgaudit',
  'pgaudit.log',
  'pgaudit.log_parameter',
  'pgaudit.log_statement_once',
  'pg_stat_statements.track',
  'pg_stat_statements.track_utility',
  'password_encryption'
)
ORDER BY name;
'@
  $flagsRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-A", "-t", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlLoggingFlags
  if ($flagsRes.ExitCode -ne 0) { throw "Failed to inspect server pg_settings logging flags." }

  $flagsRes.Output | ForEach-Object { Write-Host "  $_" }
  $flagMap = @{}
  foreach ($line in $flagsRes.Output) {
    if ("$line" -match '^([^=]+)=(.*)$') { $flagMap[$Matches[1]] = $Matches[2].Trim() }
  }

  $riskyLogging = @()
  if (-not $flagMap.ContainsKey('log_statement')) {
    $riskyLogging += "log_statement=<missing>"
  } elseif ($flagMap['log_statement'] -in @('ddl', 'mod', 'all')) {
    $riskyLogging += "log_statement=$($flagMap['log_statement'])"
  }
  if (-not $flagMap.ContainsKey('log_min_duration_statement')) {
    $riskyLogging += "log_min_duration_statement=<missing>"
  } elseif ($flagMap['log_min_duration_statement'] -ne '-1') {
    $riskyLogging += "log_min_duration_statement=$($flagMap['log_min_duration_statement'])"
  }
  if ($flagMap.ContainsKey('log_min_duration_sample') -and $flagMap['log_min_duration_sample'] -ne '-1') {
    $riskyLogging += "log_min_duration_sample=$($flagMap['log_min_duration_sample'])"
  }
  $errStmt = if ($flagMap.ContainsKey('log_min_error_statement')) { $flagMap['log_min_error_statement'] } else { '<missing>' }
  $errParamLen = if ($flagMap.ContainsKey('log_parameter_max_length_on_error')) { $flagMap['log_parameter_max_length_on_error'] } else { '<missing>' }
  if ($errParamLen -eq '<missing>' -or $errStmt -eq '<missing>') {
    $riskyLogging += "log_parameter_max_length_on_error=$errParamLen (log_min_error_statement=$errStmt)"
  } elseif ($errParamLen -ne '0' -and ($errStmt -notin @('fatal', 'panic'))) {
    $riskyLogging += "log_parameter_max_length_on_error=$errParamLen (log_min_error_statement=$errStmt)"
  }
  if ($flagMap.ContainsKey('cloudsql.enable_pgaudit') -and $flagMap['cloudsql.enable_pgaudit'] -eq 'on') {
    $paParam = if ($flagMap.ContainsKey('pgaudit.log_parameter')) { $flagMap['pgaudit.log_parameter'] } else { '<missing>' }
    $paLog = if ($flagMap.ContainsKey('pgaudit.log')) { $flagMap['pgaudit.log'] } else { '<missing>' }
    if ($paParam -ne 'off' -or $paLog -ne 'none') {
      $riskyLogging += "pgaudit(log=$paLog,log_parameter=$paParam)"
    }
  }
  if ($riskyLogging.Count -gt 0 -and -not $AllowLoggedStagingSecrets) {
    throw ("ABORT (Check 4 Gate): Server-side logging flags could record SQL secrets/parameters/SCRAM verifiers: " +
      ($riskyLogging -join ", ") +
      ". Confirm this is an isolated non-production instance (and verify external Cloud Logging layers 6-8) and re-run with -AllowLoggedStagingSecrets after reviewing Section 4.")
  }

  # Cluster-global role guard: verify samgrove_app_runtime has zero shdepend, auth memberships, or default ACLs
  $sqlClusterGuard = @'
SELECT
  (SELECT count(*) FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid WHERE r.rolname = 'samgrove_app_runtime')::text
  || '|' || (SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = 'samgrove_app_runtime' OR r.rolname = 'samgrove_app_runtime')::text
  || '|' || (SELECT count(*) FROM pg_default_acl da JOIN pg_roles r ON r.oid = da.defaclrole WHERE r.rolname = 'samgrove_app_runtime')::text;
'@
  $clusterGuardRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-A", "-t", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlClusterGuard
  if ($clusterGuardRes.ExitCode -ne 0 -or $clusterGuardRes.Output.Count -eq 0) {
    throw "Failed to inspect cluster-global dependencies for samgrove_app_runtime."
  }
  $cgParts = ("$($clusterGuardRes.Output[0])").Trim() -split '\|'
  if ($cgParts.Count -lt 3) {
    throw "Unexpected cluster-global role guard output for samgrove_app_runtime."
  }
  if ([int]$cgParts[0] -gt 0 -or [int]$cgParts[1] -gt 0 -or [int]$cgParts[2] -gt 0) {
    throw "ABORT: Cluster-global role 'samgrove_app_runtime' has existing dependencies/memberships/default ACLs (pg_shdepend=$($cgParts[0]), pg_auth_members=$($cgParts[1]), pg_default_acl=$($cgParts[2])). Use an isolated non-production instance."
  }

  # ---------------------------------------------------------------------------
  # 3. Create disposable samgrove_rls_staging database
  # ---------------------------------------------------------------------------
  Assert-LoopbackTarget
  $sqlCreateDb = @'
DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'ABORT: Control DB must be postgres, got %', current_database();
  END IF;
END $$;
DROP DATABASE IF EXISTS samgrove_rls_staging;
CREATE DATABASE samgrove_rls_staging OWNER ai_studio_admin;
'@
  $createDbRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlCreateDb
  $createDbRes.Output | ForEach-Object { Write-Host $_ }
  if ($createDbRes.ExitCode -ne 0) { throw "Failed creating samgrove_rls_staging." }

  $sqlInitCheck = @'
SELECT current_database() AS db_name,
       (SELECT count(*) FROM pg_tables WHERE schemaname = 'public') AS initial_public_tables;
'@
  $initCheckRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlInitCheck
  $initCheckRes.Output | ForEach-Object { Write-Host $_ }
  if ($initCheckRes.ExitCode -ne 0) { throw "Failed verifying initial samgrove_rls_staging state." }

  # ---------------------------------------------------------------------------
  # 4. Generate ephemeral staging-only secrets in memory
  # ---------------------------------------------------------------------------
  $rlsSecGen = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))")
  if ($rlsSecGen.ExitCode -ne 0) { throw "Failed invoking Node crypto for STAGING_RLS_SECRET." }
  $env:STAGING_RLS_SECRET = ($rlsSecGen.Output -join "").Trim()

  $rtPwdGen = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", "process.stdout.write(require('node:crypto').randomBytes(24).toString('hex'))")
  if ($rtPwdGen.ExitCode -ne 0) { throw "Failed invoking Node crypto for STAGING_RUNTIME_PASSWORD." }
  $env:STAGING_RUNTIME_PASSWORD = ($rtPwdGen.Output -join "").Trim()

  if ($env:STAGING_RLS_SECRET -notmatch '^[0-9a-f]{64}$') {
    throw "Failed to generate valid 64-char hex STAGING_RLS_SECRET."
  }
  if ($env:STAGING_RUNTIME_PASSWORD -notmatch '^[0-9a-f]{48}$') {
    throw "Failed to generate valid 48-char hex STAGING_RUNTIME_PASSWORD."
  }
  Write-Host "Staging-only secrets generated in memory (lengths verified, not logged)." -ForegroundColor Green

  # ---------------------------------------------------------------------------
  # 5. Apply Migrations in Exact Order (0000 -> 0001 -> Secret -> Seed -> 0002)
  # ---------------------------------------------------------------------------
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\0000_baseline_schema.sql"
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\0001_rls_policies.sql"

  # 5.3 Seed HMAC signing secret via parameterized Node pg ($1)
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_PORT = $env:PGPORT
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "ai_studio_admin"
  $env:SQL_PASSWORD = $env:PGPASSWORD
  try {
    $seedHmacRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @("scripts/staging-rls-provision.mjs", "seed-hmac-secret")
    $seedHmacRes.Output | ForEach-Object { Write-Host $_ }
    if ($seedHmacRes.ExitCode -ne 0) { throw "Parameterized HMAC secret seeding failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_PORT, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD -ErrorAction SilentlyContinue
  }

  # 5.4 Initial platform seed
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "ai_studio_admin"
  $env:SQL_PASSWORD = $env:PGPASSWORD
  $env:SAMGROVE_RLS_ENFORCED = "true"
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $env:STAGING_RLS_SECRET
  try {
  $seedTsx = @'
import assert from 'node:assert/strict';
import { ensurePlatformSeeded } from './src/server/seedData.ts';
import { pool } from './src/db/index.ts';

(async () => {
  const { rows } = await pool.query('SELECT current_database() AS db');
  assert.equal(rows[0].db, 'samgrove_rls_staging');
  await ensurePlatformSeeded();
  console.log('STAGING_SEED_OK');
  await pool.end();
})();
'@
    $seedRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxCli, "-") -StdinText $seedTsx
    $seedRes.Output | ForEach-Object { Write-Host $_ }
    if ($seedRes.ExitCode -ne 0) { throw "Initial platform seed failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD, Env:SAMGROVE_RLS_ENFORCED, Env:SAMGROVE_RLS_CONTEXT_SECRET -ErrorAction SilentlyContinue
  }

  # 5.5 Apply 0002 runtime role migration & set SCRAM-SHA-256 verifier (no plaintext in SQL)
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\0002_least_privilege_runtime_role.sql"
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_PORT = $env:PGPORT
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "ai_studio_admin"
  $env:SQL_PASSWORD = $env:PGPASSWORD
  try {
    $scramRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @("scripts/staging-rls-provision.mjs", "set-runtime-scram-password")
    $scramRes.Output | ForEach-Object { Write-Host $_ }
    if ($scramRes.ExitCode -ne 0) { throw "Setting SCRAM-SHA-256 verifier for samgrove_app_runtime failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_PORT, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD -ErrorAction SilentlyContinue
  }

  # ---------------------------------------------------------------------------
  # 6. Direct Runtime-Role Verification Suite AS samgrove_app_runtime (Checks 1-8)
  # ---------------------------------------------------------------------------
  $env:PGPASSWORD = $env:STAGING_RUNTIME_PASSWORD

  # Check 1
  $sqlCheck1 = @'
SELECT current_user, session_user, current_database();
SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
FROM pg_roles WHERE rolname = 'samgrove_app_runtime';
SELECT r.rolname AS inherited_role
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.roleid
JOIN pg_roles u ON u.oid = m.member
WHERE u.rolname = 'samgrove_app_runtime';
'@
  $check1Res = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "samgrove_app_runtime", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlCheck1
  $check1Res.Output | ForEach-Object { Write-Host $_ }
  if ($check1Res.ExitCode -ne 0) { throw "Check 1 failed." }

  # Check 2
  @(
    "CREATE TEMP TABLE tenants (id uuid);",
    "SELECT * FROM samgrove_security.signing_secrets;",
    "SELECT * FROM samgrove_security.tx_contexts;",
    "SELECT * FROM samgrove_security.used_nonces;",
    "SELECT * FROM samgrove_security.gatekeeper_locks;",
    "SELECT samgrove_security._hmac_sha256_hex('k', 'msg');"
  ) | ForEach-Object {
    Invoke-NegativePsqlCheck -SqlInput $_ -Description $_
  }

  # Check 3
  $sqlCheck3 = @'
BEGIN;
SELECT
  set_config('app.is_platform_owner', 'true', true),
  set_config('app.is_licensing_authority', 'true', true),
  set_config('app.auth_sync_active', 'true', true),
  set_config('app.public_inquiry_insert', 'true', true);
SELECT samgrove_security.current_mode() AS mode_after_spoof;
SELECT
  (SELECT count(*) FROM public.tenants) AS tenants_visible,
  (SELECT count(*) FROM public.company_licenses) AS licenses_visible,
  (SELECT count(*) FROM public.users) AS users_visible;
ROLLBACK;
'@
  $check3Res = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "samgrove_app_runtime", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlCheck3
  $check3Res.Output | ForEach-Object { Write-Host $_ }
  if ($check3Res.ExitCode -ne 0) { throw "Check 3 read verification failed." }

  Invoke-NegativePsqlCheck -Description "Forged GUC insert on platform_modules" -SqlInput @'
BEGIN;
SELECT set_config('app.is_platform_owner', 'true', true);
INSERT INTO public.platform_modules (key, name, category, description)
VALUES ('spoof', 'Spoof', 'Core', 'Should fail');
ROLLBACK;
'@

  # Check 4a & 4b
  Invoke-NegativePsqlCheck -Description "Check 4a forged HMAC signature" -SqlInput @'
BEGIN;
SELECT samgrove_security.authorize_tx_context(
  'platform_owner', '', 'forged-uid',
  floor(extract(epoch from clock_timestamp()))::bigint,
  'forgednonce0123456789abcdef',
  repeat('a', 64)
);
ROLLBACK;
'@
  Invoke-NegativePsqlCheck -Description "Check 4b expired timestamp" -SqlInput @'
BEGIN;
SELECT samgrove_security.authorize_tx_context(
  'platform_owner', '', 'forged-uid',
  (floor(extract(epoch from clock_timestamp()))::bigint - 300),
  'expirednonce0123456789abcde',
  repeat('a', 64)
);
ROLLBACK;
'@

  # Check 4c & 4d
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "samgrove_app_runtime"
  $env:SQL_PASSWORD = $env:STAGING_RUNTIME_PASSWORD
  $env:SAMGROVE_RLS_ENFORCED = "true"
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $env:STAGING_RLS_SECRET
  try {
    $check4cdTsx = @'
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { pool } from './src/db/index.ts';

function signProof(mode: string, tenantId: string, userUid: string, issuedAt: number, nonce: string) {
  const canonical = `${mode}|${tenantId}|${userUid}|${issuedAt}|${nonce}`;
  return crypto.createHmac('sha256', process.env.SAMGROVE_RLS_CONTEXT_SECRET!).update(canonical).digest('hex');
}

(async () => {
  const client = await pool.connect();
  try {
    const now = Math.floor(Date.now() / 1000);
    const bogusNonce = crypto.randomBytes(16).toString('hex');
    const bogusSig = signProof('platform_owner', '', 'nonexistent-owner-uid', now, bogusNonce);
    await client.query('BEGIN');
    await assert.rejects(
      client.query(
        'SELECT samgrove_security.authorize_tx_context($1,$2,$3,$4,$5,$6)',
        ['platform_owner', '', 'nonexistent-owner-uid', now, bogusNonce, bogusSig]
      ),
      /42501|DB identity verification failed/
    );
    await client.query('ROLLBACK');

    const replayNonce = crypto.randomBytes(16).toString('hex');
    const replaySig = signProof('public_catalog', '', 'anonymous:public_catalog', now, replayNonce);
    await client.query('BEGIN');
    await client.query(
      'SELECT samgrove_security.authorize_tx_context($1,$2,$3,$4,$5,$6)',
      ['public_catalog', '', 'anonymous:public_catalog', now, replayNonce, replaySig]
    );
    await client.query('COMMIT');

    await client.query('BEGIN');
    await assert.rejects(
      client.query(
        'SELECT samgrove_security.authorize_tx_context($1,$2,$3,$4,$5,$6)',
        ['public_catalog', '', 'anonymous:public_catalog', now, replayNonce, replaySig]
      ),
      /Replayed RLS context nonce rejected|42501/
    );
    await client.query('ROLLBACK');
    console.log('CHECK_4_DB_TRUTH_AND_REPLAY_OK');
  } finally {
    client.release();
    await pool.end();
  }
})();
'@
    $check4cdRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxCli, "-") -StdinText $check4cdTsx
    $check4cdRes.Output | ForEach-Object { Write-Host $_ }
    if ($check4cdRes.ExitCode -ne 0) { throw "Check 4c/4d failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD, Env:SAMGROVE_RLS_ENFORCED, Env:SAMGROVE_RLS_CONTEXT_SECRET -ErrorAction SilentlyContinue
  }

  # Check 5
  @(
    "INSERT INTO public.users (uid, email, is_platform_owner) VALUES ('evil-uid', 'evil@example.com', true);",
    "UPDATE public.users SET is_platform_owner = true;",
    "INSERT INTO public.roles (slug, name, scope, description) VALUES ('evil_role', 'Evil', 'platform', 'Should fail');",
    "INSERT INTO public.permissions (key, module_key, description) VALUES ('evil:*', 'company_org', 'Should fail');",
    "INSERT INTO public.role_permissions (role_id, permission_id) VALUES (1, 1);"
  ) | ForEach-Object {
    Invoke-NegativePsqlCheck -SqlInput $_ -Description "Check 5 RBAC/users direct write blocked: $_"
  }

  # Check 6
  $sqlCheck6 = @'
BEGIN;
UPDATE public.license_history_events SET reason = 'tampered';
DELETE FROM public.license_validation_logs;
DELETE FROM public.audit_logs;
DELETE FROM public.installation_update_logs;
ROLLBACK;
'@
  $check6Res = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "samgrove_app_runtime", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlCheck6
  $check6Res.Output | ForEach-Object { Write-Host $_ }
  if ($check6Res.ExitCode -ne 0) { throw "Check 6 failed." }

  # Check 7 -- Persistent End-to-End Application Smoke Test
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "samgrove_app_runtime"
  $env:SQL_PASSWORD = $env:STAGING_RUNTIME_PASSWORD
  $env:SAMGROVE_RLS_ENFORCED = "true"
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $env:STAGING_RLS_SECRET
  $env:PLATFORM_OWNER_EMAIL = $PlatformOwnerEmail
  try {
  $smokeTsx = @'
import assert from 'node:assert/strict';
import express from 'express';
import { createApiRouter } from './src/server/routes.ts';
import { pool, withTenantDb } from './src/db/index.ts';
import { softwareReleases } from './src/db/schema.ts';

(async () => {
  const app = express();
  app.use(express.json());
  app.use('/api', createApiRouter({
    verifyIdToken: async (token) => {
      if (token === 'owner-tok') return { uid: 'stage-owner', email: process.env.PLATFORM_OWNER_EMAIL!, email_verified: true, name: 'Owner' };
      if (token === 'alice-tok') return { uid: 'stage-alice', email: 'alice@padmaretail.example', email_verified: true, name: 'Alice' };
      throw new Error('bad token');
    }
  }));
  const server = app.listen(0);
  const port = (server.address() as any).port;
  const base = `http://127.0.0.1:${port}/api`;

  try {
    const dbIdentity = await pool.query('SELECT current_database() AS db, current_user AS usr');
    assert.equal(dbIdentity.rows[0].db, 'samgrove_rls_staging');
    assert.equal(dbIdentity.rows[0].usr, 'samgrove_app_runtime');

    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    const cat = await (await fetch(`${base}/public/catalog`)).json();
    assert.ok(cat.products.length >= 4 && cat.modules.length >= 30);

    const inq = await fetch(`${base}/public/inquiries`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Staging Lead',
        companyName: 'Stage Co',
        email: 'lead@stage.example',
        productSlug: 'bikribolt',
        deploymentPreference: 'cloud',
        message: 'Stage verification inquiry'
      })
    });
    assert.equal(inq.status, 201);

    const ownerMe = await (await fetch(`${base}/auth/me`, { headers: { Authorization: 'Bearer owner-tok' } })).json();
    assert.equal(ownerMe.actor.isPlatformOwner, true);
    const primaryTenantId = ownerMe.actor.memberships[0].tenantId;

    const overview = await fetch(`${base}/licensing/admin/overview`, { headers: { Authorization: 'Bearer owner-tok' } });
    assert.equal(overview.status, 200);

    const licCompany = await fetch(`${base}/licensing/admin/companies`, {
      method: 'POST',
      headers: { Authorization: 'Bearer owner-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        companyCode: 'STAGECO01',
        name: 'Stage Rehearsal Co',
        primaryEmail: 'ops@stageco.example',
        countryCode: 'BD',
        billingCurrency: 'BDT'
      })
    });
    assert.equal(licCompany.status, 201);

    const pubKeyRes = await fetch(`${base}/licensing/public-key`);
    assert.equal(pubKeyRes.status, 200);
    const pubKeyJson = await pubKeyRes.json();
    if (pubKeyJson.sampleInstallation) {
      const valRes = await fetch(`${base}/licensing/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          licenseKey: pubKeyJson.sampleInstallation.licenseKey,
          installationUuid: pubKeyJson.sampleInstallation.installationUuid,
          domain: pubKeyJson.sampleInstallation.domain,
          refreshToken: false
        })
      });
      assert.equal(valRes.status, 200);
    }

    const newTenantRes = await fetch(`${base}/platform/tenants`, {
      method: 'POST',
      headers: { Authorization: 'Bearer owner-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Stage Tenant Two',
        slug: 'stage-tenant-two',
        contactEmail: 'admin@stagetwo.example'
      })
    });
    assert.equal(newTenantRes.status, 201);
    const newTenant = await newTenantRes.json();

    const primaryWorkspace = await fetch(`${base}/tenant/overview`, {
      headers: { Authorization: 'Bearer owner-tok', 'x-tenant-id': primaryTenantId }
    });
    assert.equal(primaryWorkspace.status, 200);

    const switchedWorkspace = await fetch(`${base}/tenant/overview`, {
      headers: { Authorization: 'Bearer owner-tok', 'x-tenant-id': newTenant.id }
    });
    assert.equal(switchedWorkspace.status, 200);

    const modUpdate = await fetch(`${base}/tenant/modules/physical_commerce`, {
      method: 'PATCH',
      headers: { Authorization: 'Bearer owner-tok', 'x-tenant-id': newTenant.id, 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: false })
    });
    assert.equal(modUpdate.status, 200);

    const aliceMe = await (await fetch(`${base}/auth/me`, { headers: { Authorization: 'Bearer alice-tok' } })).json();
    assert.equal(aliceMe.actor.isPlatformOwner, false);

    const licDenied = await fetch(`${base}/licensing/admin/overview`, { headers: { Authorization: 'Bearer alice-tok' } });
    assert.equal(licDenied.status, 403);

    const tenantDenied = await fetch(`${base}/tenant/overview`, {
      headers: { Authorization: 'Bearer alice-tok', 'x-tenant-id': newTenant.id }
    });
    assert.equal(tenantDenied.status, 403);

    const platformOv = await (await fetch(`${base}/platform/overview`, { headers: { Authorization: 'Bearer owner-tok' } })).json();
    assert.ok(platformOv.auditLogs.some((a: any) => a.action === 'tenant.provisioned'));
    assert.ok(platformOv.auditLogs.some((a: any) => a.action === 'tenant.module.toggled'));

    await withTenantDb({ mode: 'public_catalog' }, async (tx) => {
      const rels = await tx.select().from(softwareReleases);
      assert.ok(rels.every((r) => r.approvalStatus === 'approved'));
    });

    console.log('SAMGROVE_STAGING_E2E_SMOKE_OK');
  } finally {
    server.close();
    await pool.end();
  }
})();
'@
    $smokeRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxCli, "-") -StdinText $smokeTsx
    $smokeRes.Output | ForEach-Object { Write-Host $_ }
    if ($smokeRes.ExitCode -ne 0) { throw "Check 7 E2E smoke test failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD, Env:SAMGROVE_RLS_ENFORCED, Env:SAMGROVE_RLS_CONTEXT_SECRET, Env:PLATFORM_OWNER_EMAIL -ErrorAction SilentlyContinue
  }

  # Check 8
  $sqlCheck8 = @'
SELECT
  samgrove_security.current_mode() AS mode_outside_tx,
  samgrove_security.current_tenant_id() AS tenant_outside_tx,
  (SELECT count(*) FROM public.company_licenses) AS visible_licenses;
'@
  $check8Res = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "samgrove_app_runtime", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlCheck8
  $check8Res.Output | ForEach-Object { Write-Host $_ }
  if ($check8Res.ExitCode -ne 0) { throw "Check 8 failed." }

  # ---------------------------------------------------------------------------
  # 7. Ordered Rollback Rehearsal (0002 down -> lockout verify -> 0001 down)
  # ---------------------------------------------------------------------------
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\rollback\0002_least_privilege_runtime_role_down.sql"

  $env:PGPASSWORD = $env:STAGING_RUNTIME_PASSWORD
  Invoke-NegativePsqlCheck -Description "Verify samgrove_app_runtime lockout BEFORE disabling RLS" -SqlInput "SELECT count(*) FROM public.tenants;"

  Set-PgPasswordFromSecureString -SecureValue $AdminSecure
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\rollback\0001_rls_policies_down.sql"

  $sqlRollbackVerify = @'
SELECT
  (SELECT count(*) FILTER (WHERE rowsecurity) FROM pg_tables WHERE schemaname = 'public') AS rls_enabled_tables,
  (SELECT count(*) FROM pg_policies WHERE schemaname = 'public') AS remaining_policies,
  (SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = 'PUBLIC' AND table_schema = 'public') AS public_schema_grants,
  EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'samgrove_security') AS has_security_schema;
'@
  $rbVerifyRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "samgrove_rls_staging", "-v", "ON_ERROR_STOP=1") -StdinText $sqlRollbackVerify
  $rbVerifyRes.Output | ForEach-Object { Write-Host $_ }
  if ($rbVerifyRes.ExitCode -ne 0) { throw "Rollback verification query failed." }

  $rehearsalSucceeded = $true

  # ---------------------------------------------------------------------------
  # 8. Success-Only Disposable Database Drop (strictly samgrove_rls_staging)
  # ---------------------------------------------------------------------------
  if ($DropDatabaseOnSuccess) {
    Assert-LoopbackTarget
    Set-PgPasswordFromSecureString -SecureValue $AdminSecure
    $sqlDropStaging = @'
DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'ABORT: DROP DATABASE must run from postgres control DB, got %', current_database();
  END IF;
END $$;
DROP DATABASE IF EXISTS samgrove_rls_staging;
'@
    $dropRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlDropStaging
    $dropRes.Output | ForEach-Object { Write-Host $_ }
    if ($dropRes.ExitCode -ne 0) { throw "Failed dropping samgrove_rls_staging during success cleanup." }
    Write-Host "Disposable staging database 'samgrove_rls_staging' dropped cleanly." -ForegroundColor Green
  } else {
    Write-Host "Rehearsal succeeded. 'samgrove_rls_staging' retained (pass -DropDatabaseOnSuccess to drop automatically after success)." -ForegroundColor Yellow
  }
} finally {
  if (-not $rehearsalSucceeded) {
    Write-Warning "Rehearsal stopped before completion. 'samgrove_rls_staging' was NOT auto-dropped so diagnostic state is preserved."
    if ($proxyErrLog -and (Test-Path $proxyErrLog)) {
      $errTail = Get-Content -Path $proxyErrLog -Tail 20 -ErrorAction SilentlyContinue
      if ($errTail) {
        Write-Host "=== Cloud SQL Auth Proxy diagnostic stderr (last 20 lines) ===" -ForegroundColor Yellow
        $errTail | ForEach-Object { Write-Host $_ }
      }
    }
  }

  # 1. Restore pre-existing PG* environment variables and clear rehearsal/staging variables
  foreach ($varName in $trackedOriginalEnvVars) {
    try {
      if ($originalEnvState.ContainsKey($varName)) {
        $orig = $originalEnvState[$varName]
        if ($orig.Existed) {
          Set-Item -Path ("Env:" + $varName) -Value $orig.Value -ErrorAction Stop
        } elseif (Test-Path ("Env:" + $varName)) {
          Remove-Item -Path ("Env:" + $varName) -ErrorAction Stop
        }
        $orig.Value = $null
      }
    } catch {
      $cleanupFailures.Add("Failed restoring Env:${varName}: $($_.Exception.Message)")
    }
  }

  $envVarsToClear = @(
    "STAGING_RLS_SECRET", "STAGING_RUNTIME_PASSWORD",
    "SQL_HOST", "SQL_PORT", "SQL_DB_NAME", "SQL_USER", "SQL_PASSWORD",
    "SAMGROVE_RLS_ENFORCED", "SAMGROVE_RLS_CONTEXT_SECRET",
    "PLATFORM_OWNER_EMAIL"
  )
  foreach ($envName in $envVarsToClear) {
    try {
      if (Test-Path "Env:$envName") {
        Remove-Item "Env:$envName" -ErrorAction Stop
      }
    } catch {
      $cleanupFailures.Add("Failed clearing Env:${envName}: $($_.Exception.Message)")
    }
  }
  try {
    Get-ChildItem Env: -ErrorAction Stop | Where-Object {
      $_.Name -match '^(SAMGROVE_RLS_|STAGING_|SQL_)'
    } | ForEach-Object {
      Remove-Item ("Env:" + $_.Name) -ErrorAction Stop
    }
  } catch {
    $cleanupFailures.Add("Failed sweeping staging Env:* variables: $($_.Exception.Message)")
  }

  # 2. Dispose SecureString and sensitive variables
  try {
    if ($AdminSecure) {
      $AdminSecure.Dispose()
      $AdminSecure = $null
    }
  } catch {
    $cleanupFailures.Add("Failed disposing SecureString `$AdminSecure: $($_.Exception.Message)")
  }

  # 3. Stop ONLY the cloud-sql-proxy process started by this script
  if ($proxyProc) {
    try {
      $proxyProc.Refresh()
      if (-not $proxyProc.HasExited) {
        Stop-Process -Id $proxyProc.Id -Force -ErrorAction Stop
        if (-not $proxyProc.WaitForExit(5000)) {
          $cleanupFailures.Add("cloud-sql-proxy PID $($proxyProc.Id) did not exit within 5000ms.")
        }
      }
    } catch {
      $cleanupFailures.Add("Failed stopping cloud-sql-proxy PID $($proxyProc.Id): $($_.Exception.Message)")
    }
  }

  # 4. Delete ONLY temporary files created by this script
  foreach ($tf in $tempFiles) {
    if ($tf -and (Test-Path $tf)) {
      try {
        Remove-Item -Path $tf -Force -ErrorAction Stop
        if (Test-Path $tf) {
          $cleanupFailures.Add("Temporary file still present after deletion: $tf")
        }
      } catch {
        $cleanupFailures.Add("Failed deleting temporary file ${tf}: $($_.Exception.Message)")
      }
    }
  }

  # 5. Clear PowerShell session history
  try {
    Clear-History -ErrorAction Stop
  } catch {
    $cleanupFailures.Add("Failed clearing PowerShell history: $($_.Exception.Message)")
  }

  # 6. Explicitly surface any cleanup failures without masking an earlier try exception
  if ($cleanupFailures.Count -gt 0) {
    $cleanupSummary = "GLOBAL CLEANUP INCOMPLETE: " + ($cleanupFailures -join " | ")
    Write-Error $cleanupSummary -ErrorAction Continue
    if ($rehearsalSucceeded) {
      throw $cleanupSummary
    }
  } else {
    Write-Host "Global cleanup verified (env vars, SecureString, proxy PID, temp files, history)." -ForegroundColor Green
  }
}
