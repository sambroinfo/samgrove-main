<#
.SYNOPSIS
  SAMGROVE PostgreSQL RLS Operator Preflight (Strictly Read-Only, Windows PowerShell 5.1).

.DESCRIPTION
  Performs read-only workstation, GCP Cloud SQL, and PostgreSQL (-d postgres)
  verification checks BEFORE any operator rehearsal or migration is considered:
    1-3. Target non-production Cloud SQL designation & connection identity match.
    4-5. Eight-layer PostgreSQL & Cloud SQL observability / secret-logging gate.
    6-7. Cluster-level samgrove_app_runtime existence & pg_shdepend dependency check.
    8.   ai_studio_admin role privilege flags (rolcreatedb, rolcreaterole, rolsuper, rolbypassrls).
    9.   Target backup / PITR / disposability metadata verification.
    10.  Sensitive environment & .env* file inspection (without printing values).
    11.  Windows PowerShell 5.1 tools, npm packages, clean Git tree, and port check.

  Strictly read-only: creates/drops/alters NO databases or roles, provisions NO
  secrets or SCRAM verifiers, runs NO migrations/rollbacks, executes SELECT-only
  catalog queries against -d postgres, captures and restores pre-existing
  environment variables, and cleans up only script-owned proxy PID & temp files.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-StagingRlsPreflight.ps1 `
    -NonProdProjectId "my-nonprod-project" `
    -Region "asia-southeast1" `
    -NonProdInstanceName "samgrove-staging" `
    -KnownProdInstanceName "samgrove-prod"
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-z0-9-]+$')]
  [string]$NonProdProjectId,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-z0-9-]+$')]
  [string]$Region,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-z0-9-]+$')]
  [string]$NonProdInstanceName,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-z0-9-]+$')]
  [string]$KnownProdInstanceName,

  [ValidateRange(1024, 65535)]
  [int]$Port = 5432
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) {
  Write-Warning "Detected PowerShell $($PSVersionTable.PSVersion). Target runtime is Windows PowerShell 5.1."
}

if (-not (Test-Path "drizzle\0000_baseline_schema.sql") -or -not (Test-Path "scripts\staging-rls-provision.mjs")) {
  throw "PREFLIGHT BLOCKED: Run from SAMGROVE repository root (drizzle\0000_baseline_schema.sql not found)."
}

# UTF-8 without BOM for piped stdin to psql.exe / node / gcloud
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$commonHelperPath = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { Join-Path $PSScriptRoot "StagingRls.Common.ps1" } else { Join-Path (Get-Location).Path "scripts\StagingRls.Common.ps1" }
if (-not (Test-Path -LiteralPath $commonHelperPath -PathType Leaf)) {
  throw "PREFLIGHT BLOCKED: Missing shared helper '$commonHelperPath'."
}
. $commonHelperPath

Disable-StagingRlsPsReadLineHistory

function Test-StagingRlsEnvEntries {
  param(
    [Parameter()][object[]]$EnvEntries = @()
  )
  $foundBlockers = New-Object System.Collections.Generic.List[string]
  $foundManuals = New-Object System.Collections.Generic.List[string]

  foreach ($entry in @($EnvEntries)) {
    if ($null -eq $entry) { continue }

    $name = $null
    $rawEntryVal = $null
    if ($entry -is [System.Collections.IDictionary]) {
      if ($entry.Contains("Name")) { $name = [string]$entry["Name"] }
      if ($entry.Contains("Value")) { $rawEntryVal = $entry["Value"] }
    } else {
      $nameProp = $entry.PSObject.Properties["Name"]
      if ($null -eq $nameProp) { continue }
      $name = [string]$nameProp.Value
      $valProp = $entry.PSObject.Properties["Value"]
      if ($null -ne $valProp) { $rawEntryVal = $valProp.Value }
    }

    if ([string]::IsNullOrEmpty($name)) { continue }
    $isNullVal = ($null -eq $rawEntryVal)
    $val = if ($isNullVal) { "" } else { [string]$rawEntryVal }
    $hasVal = (-not $isNullVal) -and (-not [string]::IsNullOrWhiteSpace($val))

    if ($name -ieq "SAMGROVE_RLS_ENFORCED") {
      if ([string]::IsNullOrEmpty($val)) {
        continue
      }
      if ([string]::IsNullOrWhiteSpace($val)) {
        $foundBlockers.Add("ENV[$name]: SAMGROVE_RLS_ENFORCED contains a whitespace-only value (fail closed).")
        continue
      }
      $envNorm = $val.Trim().ToLowerInvariant()
      if ($envNorm -in @("true", "1", "yes")) {
        $foundBlockers.Add("ENV[$name]: SAMGROVE_RLS_ENFORCED is enabled; must remain unset/disabled during preflight.")
      } elseif ($envNorm -notin @("false", "0", "no", "off")) {
        $foundBlockers.Add("ENV[$name]: SAMGROVE_RLS_ENFORCED has unrecognized or ambiguous value (fail closed).")
      }
      continue
    }

    if ($name -ilike "SAMGROVE_RLS_*") {
      if ($hasVal) {
        $foundBlockers.Add("ENV[$name]: Pre-existing RLS secret/parameter detected in shell environment; clear before preflight.")
      }
      continue
    }

    if ($name -ilike "STAGING_*") {
      if ($name -imatch '(SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL)' -and $hasVal) {
        $foundBlockers.Add("ENV[$name]: Pre-existing staging secret/credential detected in shell environment; clear before preflight.")
      } elseif ($hasVal) {
        $foundManuals.Add("ENV[$name]: Non-empty STAGING_* configuration present; verify it is non-sensitive and intended.")
      }
      continue
    }

    if ($name -ilike "SQL_*") {
      if ($name -imatch '(PASSWORD|SECRET|KEY|TOKEN|URI|URL)' -and $hasVal) {
        $foundBlockers.Add("ENV[$name]: Pre-existing database credential variable set in shell environment; clear dev/prod SQL credentials before preflight.")
      } elseif ($name -ieq "SQL_HOST" -and $hasVal -and ($val.Trim() -notin @("127.0.0.1", "localhost"))) {
        $foundBlockers.Add("ENV[$name]: Non-loopback SQL_HOST pre-set in shell environment.")
      } elseif ($name -ieq "SQL_DB_NAME" -and $hasVal -and ($val.Trim() -ne "samgrove_rls_staging")) {
        $foundBlockers.Add("ENV[$name]: SQL_DB_NAME pre-set to a database other than samgrove_rls_staging.")
      } elseif ($hasVal) {
        $foundManuals.Add("ENV[$name]: SQL_* configuration variable present; confirm non-production target.")
      }
      continue
    }

    if ($name -ieq "PGPASSWORD") {
      if ($hasVal) {
        $foundBlockers.Add("ENV[PGPASSWORD]: Pre-existing PGPASSWORD detected in shell environment (will be preserved/restored by preflight, but lingering dev/prod credentials must be cleared before execution).")
      }
      continue
    }

    if ($name -ieq "PLATFORM_OWNER_EMAIL") {
      if ($hasVal) {
        $foundManuals.Add("ENV[PLATFORM_OWNER_EMAIL]: Platform owner email config variable is set (non-secret); verify it matches the intended test identity.")
      }
      continue
    }

    if ($name -in @("SAMGROVE_LICENSE_PRIVATE_KEY", "FIREBASE_PRIVATE_KEY", "DATABASE_URL") -and $hasVal) {
      $foundBlockers.Add("ENV[$name]: Production/private signing or DB connection variable detected in shell environment.")
      continue
    }

    if ($name -in @("PGPASSFILE", "PGSERVICE", "PGOPTIONS", "PGSYSCONFDIR") -and $hasVal) {
      $foundManuals.Add("ENV[$name]: PostgreSQL client override variable is set in environment; confirm it does not redirect auth or session options.")
    }
  }

  return [pscustomobject]@{
    Blockers     = @($foundBlockers.ToArray())
    ManualChecks = @($foundManuals.ToArray())
  }
}

function Test-StagingRlsDotEnvLines {
  param(
    [Parameter(Mandatory = $true)][string]$FileName,
    [Parameter()][object[]]$Lines = @()
  )
  $foundBlockers = New-Object System.Collections.Generic.List[string]
  $foundManuals = New-Object System.Collections.Generic.List[string]

  $lineNo = 0
  foreach ($rawLine in @($Lines)) {
    $lineNo++
    $trimmed = if ($null -eq $rawLine) { "" } else { "$rawLine".Trim() }
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith("#")) { continue }

    if ($trimmed -match '-----BEGIN\s+[A-Z0-9\s]*PRIVATE KEY-----') {
      $foundBlockers.Add("FILE[${FileName}:$lineNo]: Private key block detected inside .env file (prohibited).")
      continue
    }

    if ($trimmed -notmatch '^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
      $foundManuals.Add("FILE[${FileName}:$lineNo]: Non-standard line format could not be parsed as KEY=VALUE; inspect manually without exposing secrets.")
      continue
    }

    $k = $Matches[1]
    $vRaw = $Matches[2].Trim()
    $vMalformed = $false
    $vClean = ""

    if ($vRaw.StartsWith('"') -or $vRaw.StartsWith("'")) {
      $quoteChar = $vRaw[0]
      $escaped = $false
      $closeIdx = -1
      if ($quoteChar -eq '"') {
        for ($idx = 1; $idx -lt $vRaw.Length; $idx++) {
          $ch = $vRaw[$idx]
          if ($escaped) {
            $escaped = $false
            continue
          }
          if ($ch -eq '\') {
            $escaped = $true
            continue
          }
          if ($ch -eq '"') {
            $closeIdx = $idx
            break
          }
        }
      } elseif ($vRaw.Length -ge 2) {
        $closeIdx = $vRaw.IndexOf("'", 1)
      }
      if ($closeIdx -lt 0 -or $escaped) {
        $vMalformed = $true
        $vClean = $vRaw.Substring(1).Trim()
      } else {
        $vClean = $vRaw.Substring(1, $closeIdx - 1).Trim()
        $trailing = $vRaw.Substring($closeIdx + 1).Trim()
        if (-not [string]::IsNullOrWhiteSpace($trailing) -and -not $trailing.StartsWith("#")) {
          $vMalformed = $true
        }
      }
    } else {
      if ($vRaw.StartsWith("#")) {
        $vClean = ""
      } elseif ($vRaw -match '^(.*?)\s+#.*$') {
        $vClean = $Matches[1].Trim()
      } else {
        $vClean = $vRaw
      }
    }

    $vHasVal = -not [string]::IsNullOrWhiteSpace($vClean)

    if ($k -ieq "SAMGROVE_RLS_ENFORCED") {
      $vNorm = $vClean.ToLowerInvariant()
      if ($vMalformed) {
        $foundBlockers.Add("FILE[${FileName}:$lineNo]: SAMGROVE_RLS_ENFORCED has malformed quoting/trailing syntax (fail closed).")
      } elseif ($vNorm -in @("true", "1", "yes")) {
        $foundBlockers.Add("FILE[${FileName}:$lineNo]: SAMGROVE_RLS_ENFORCED is enabled in file.")
      } elseif ($vNorm -notin @("", "false", "0", "no", "off")) {
        $foundBlockers.Add("FILE[${FileName}:$lineNo]: SAMGROVE_RLS_ENFORCED has unrecognized or ambiguous value (fail closed).")
      }
    } elseif ($k -in @("SAMGROVE_RLS_CONTEXT_SECRET", "SAMGROVE_LICENSE_PRIVATE_KEY", "FIREBASE_PRIVATE_KEY", "STAGING_RLS_SECRET", "STAGING_RUNTIME_PASSWORD") -and ($vHasVal -or $vMalformed)) {
      $foundBlockers.Add("FILE[${FileName}:$lineNo]: Prohibited secret/signing key variable '$k' is populated on disk.")
    } elseif (($k -in @("SQL_PASSWORD", "SQL_ADMIN_PASSWORD", "PGPASSWORD", "DATABASE_URL") -or ($k -imatch '^SQL_.*(PASSWORD|SECRET|KEY|TOKEN|URI|URL)$')) -and ($vHasVal -or $vMalformed)) {
      $foundBlockers.Add("FILE[${FileName}:$lineNo]: Database credential variable '$k' is populated on disk.")
    } elseif (($k -ilike "SAMGROVE_RLS_*" -or $k -ilike "STAGING_*") -and $k -imatch '(SECRET|PASSWORD|TOKEN|KEY)' -and ($vHasVal -or $vMalformed)) {
      $foundBlockers.Add("FILE[${FileName}:$lineNo]: Sensitive variable '$k' is populated on disk.")
    } elseif ($k -in @("SQL_HOST", "SQL_DB_NAME", "SQL_USER", "SQL_ADMIN_USER") -and ($vHasVal -or $vMalformed)) {
      if ($vMalformed) {
        $foundManuals.Add("FILE[${FileName}:$lineNo]: '$k' has malformed quoting/trailing syntax; inspect manually without exposing secrets.")
      } elseif ($k -ieq "SQL_DB_NAME" -and $vClean -ne "samgrove_rls_staging") {
        $foundManuals.Add("FILE[${FileName}:$lineNo]: '$k' is set to a non-staging database name; verify it is not used during staging rehearsal.")
      } else {
        $foundManuals.Add("FILE[${FileName}:$lineNo]: '$k' is defined in file; confirm rehearsal overrides or skips it cleanly.")
      }
    }
  }

  return [pscustomobject]@{
    Blockers     = @($foundBlockers.ToArray())
    ManualChecks = @($foundManuals.ToArray())
  }
}

# =============================================================================
# Capture Original Environment Variable State (Never Print Original Values)
# =============================================================================
$trackedEnvVars = @("PGHOST", "PGPORT", "PGPASSWORD")
$originalEnvState = Save-TrackedEnvState -VarNames $trackedEnvVars

$proxyProc = $null
$AdminSecure = $null
$tempFiles = New-Object System.Collections.Generic.List[string]
$cleanupFailures = New-Object System.Collections.Generic.List[string]
$preflightCompleted = $false

$blockers = New-Object System.Collections.Generic.List[string]
$manualChecks = New-Object System.Collections.Generic.List[string]

try {
  # ===========================================================================
  # 1. Local Prerequisites, Clean Git Tree & Port Check (Check 11)
  # ===========================================================================
  Write-Host "`n=== Check 11: Local Windows PowerShell 5.1 Tools, Dependencies, Git & Port ===" -ForegroundColor Cyan
  foreach ($tool in @("node", "npm", "psql", "gcloud", "git")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
      throw "PREFLIGHT BLOCKED: Required tool '$tool' not found on PATH."
    }
  }

  $nodeVer = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-v")
  if ($nodeVer.ExitCode -ne 0) { throw "PREFLIGHT BLOCKED: 'node -v' failed." }
  $npmVer = Invoke-NativeSafe -FilePath "npm" -ArgumentList @("-v")
  if ($npmVer.ExitCode -ne 0) { throw "PREFLIGHT BLOCKED: 'npm -v' failed." }
  $psqlVer = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("--version")
  if ($psqlVer.ExitCode -ne 0) { throw "PREFLIGHT BLOCKED: 'psql --version' failed." }
  $gcloudVer = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @("--version")
  if ($gcloudVer.ExitCode -ne 0) { throw "PREFLIGHT BLOCKED: 'gcloud --version' failed." }

  $depCheck = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", "['pg','drizzle-orm','express','zod','tsx'].forEach((m)=>require.resolve(m)); console.log('NPM_DEPS_OK');")
  if ($depCheck.ExitCode -ne 0) {
    throw "PREFLIGHT BLOCKED: Required local packages are missing; run 'bun install --frozen-lockfile' from the repository root."
  }

  $tsxCli = Join-Path (Get-Location).Path "node_modules\tsx\dist\cli.mjs"
  if (-not (Test-Path -LiteralPath $tsxCli -PathType Leaf)) {
    throw "PREFLIGHT BLOCKED: Local TSX entry point node_modules\tsx\dist\cli.mjs is missing. Run 'bun install --frozen-lockfile' first."
  }
  $tsxVer = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxCli, "--version")
  if ($tsxVer.ExitCode -ne 0) { throw "PREFLIGHT BLOCKED: Direct Node execution of the local TSX entry point failed." }

  Write-Host ("  node: {0} | npm: {1} | psql: {2}" -f ($nodeVer.Output -join ""), ($npmVer.Output -join ""), ($psqlVer.Output -join ""))

  $proxyExe = Resolve-CloudSqlProxyExecutable -AbortPrefix "PREFLIGHT BLOCKED"
  $proxyVer = Invoke-NativeSafe -FilePath $proxyExe -ArgumentList @("--version")
  if ($proxyVer.ExitCode -ne 0) {
    throw "PREFLIGHT BLOCKED: '$proxyExe --version' failed."
  }
  Write-Host ("  proxy: {0}" -f ($proxyVer.Output -join ""))

  $gitCheck = Invoke-NativeSafe -FilePath "git" -ArgumentList @("status", "--short")
  if ($gitCheck.ExitCode -ne 0) {
    throw "PREFLIGHT BLOCKED: 'git status --short' failed."
  }
  $dirtyLines = @($gitCheck.Output | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
  if ($dirtyLines.Count -gt 0) {
    $dirtyLines | ForEach-Object { Write-Host "  DIRTY: $_" -ForegroundColor Yellow }
    throw "PREFLIGHT BLOCKED: Git working tree is not clean. Commit, stash, or remove dirty files first."
  }

  Assert-LoopbackPortAvailable -Port $Port -AbortPrefix "PREFLIGHT BLOCKED"

  # ===========================================================================
  # 2. Sensitive Environment & .env* Inspection (Check 10 - Never Print Values)
  # ===========================================================================
  Write-Host "`n=== Check 10: Sensitive Environment & .env* Inspection (Names & Reasons Only) ===" -ForegroundColor Cyan

  $allEnv = @(Get-ChildItem Env: -ErrorAction Stop)
  $envResult = Test-StagingRlsEnvEntries -EnvEntries $allEnv
  foreach ($b in $envResult.Blockers) { $blockers.Add($b) }
  foreach ($m in $envResult.ManualChecks) { $manualChecks.Add($m) }

  $envFiles = @(Get-ChildItem -Path "." -Filter ".env*" -File -Force -ErrorAction Stop | Where-Object { $_.Name -ne ".env.example" })
  foreach ($ef in $envFiles) {
    $fileReadable = $true
    $lines = @()
    try {
      $lines = @(Get-Content -LiteralPath $ef.FullName -ErrorAction Stop)
    } catch {
      $fileReadable = $false
      $blockers.Add("FILE[$($ef.Name)]: Unable to inspect .env file safely ($($_.Exception.Message)).")
    }
    if (-not $fileReadable) { continue }

    $fileResult = Test-StagingRlsDotEnvLines -FileName $ef.Name -Lines $lines
    foreach ($b in $fileResult.Blockers) { $blockers.Add($b) }
    foreach ($m in $fileResult.ManualChecks) { $manualChecks.Add($m) }
  }

  if ($blockers.Count -gt 0) {
    Write-Host "`nEnvironment / .env Blockers Found (values redacted):" -ForegroundColor Red
    $blockers | ForEach-Object { Write-Host "  [BLOCKED] $_" -ForegroundColor Red }
    throw "PREFLIGHT BLOCKED: Resolve environment / .env blockers above before proceeding."
  }
  Write-Host "  Environment & .env* check passed (no pre-existing secrets or RLS enforcement flags found)." -ForegroundColor Green

  # ===========================================================================
  # 3. Target Non-Production Identity, Insights, Flags & Backups (Checks 1, 2, 3, 5, 9)
  # ===========================================================================
  $InstanceConnectionName = "${NonProdProjectId}:${Region}:${NonProdInstanceName}"
  if ($NonProdInstanceName -eq $KnownProdInstanceName) {
    throw "PREFLIGHT BLOCKED: Target instance '$NonProdInstanceName' matches -KnownProdInstanceName!"
  }
  if ($NonProdInstanceName -match '(^|-)(prod|production)($|-)' -or $NonProdProjectId -match '(^|-)(prod|production)($|-)') {
    throw "PREFLIGHT BLOCKED: Target project/instance naming indicates production ('$InstanceConnectionName')."
  }

  Write-Host "`n=== Checks 1-3, 5, 9: Cloud SQL Instance Metadata, Observability & Backups (Read-Only) ===" -ForegroundColor Cyan
  $descJsonRes = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @(
    "sql", "instances", "describe", $NonProdInstanceName,
    "--project=$NonProdProjectId",
    "--format=json"
  )
  if ($descJsonRes.ExitCode -ne 0) {
    throw "PREFLIGHT BLOCKED: 'gcloud sql instances describe' failed for '$InstanceConnectionName'."
  }

  $instObj = ($descJsonRes.Output -join "`n") | ConvertFrom-Json
  $resolvedConn = [string](Get-JsonProp -Object $instObj -Name "connectionName")
  if ($resolvedConn -ne $InstanceConnectionName) {
    throw "PREFLIGHT BLOCKED: Connection name mismatch: expected '$InstanceConnectionName', got '$resolvedConn'."
  }
  $instSettings = Get-JsonProp -Object $instObj -Name "settings"
  $userLabels = Get-JsonProp -Object $instSettings -Name "userLabels"
  $envLabel = Get-JsonProp -Object $userLabels -Name "env"
  $environmentLabel = Get-JsonProp -Object $userLabels -Name "environment"
  foreach ($lbl in @($envLabel, $environmentLabel)) {
    if ($lbl -and ("$lbl".Trim().ToLowerInvariant() -in @("prod", "production"))) {
      throw "PREFLIGHT BLOCKED: Target Cloud SQL instance carries a production label ('$lbl')."
    }
  }

  $descYamlRes = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @(
    "sql", "instances", "describe", $NonProdInstanceName,
    "--project=$NonProdProjectId",
    "--format=yaml(name,project,region,connectionName,databaseVersion,state,settings.tier,settings.userLabels,settings.deletionProtectionEnabled,settings.backupConfiguration,settings.databaseFlags,settings.insightsConfig)"
  )
  if ($descYamlRes.ExitCode -eq 0) {
    $descYamlRes.Output | ForEach-Object { Write-Host "  $_" }
  }

  # Backup / PITR inspection (Check 9)
  $backupCfg = Get-JsonProp -Object $instSettings -Name "backupConfiguration"
  $backupsEnabled = [bool](Get-JsonProp -Object $backupCfg -Name "enabled")
  $pitrEnabled = [bool](Get-JsonProp -Object $backupCfg -Name "pointInTimeRecoveryEnabled")
  $backupsListRes = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @(
    "sql", "backups", "list",
    "--instance=$NonProdInstanceName",
    "--project=$NonProdProjectId",
    "--limit=5",
    "--format=table(id,type,status,windowStartTime)"
  )
  if ($backupsListRes.ExitCode -ne 0) {
    $manualChecks.Add("Check 9: Unable to list Cloud SQL backups; verify target instance disposability or backup manually.")
  } else {
    Write-Host "`n  Recent Backups:" -ForegroundColor Cyan
    $backupsListRes.Output | ForEach-Object { Write-Host "  $_" }
  }
  if (-not $backupsEnabled) {
    $manualChecks.Add("Check 9: Automated backups disabled on '$NonProdInstanceName' (PITR=$pitrEnabled); confirm instance contains disposable non-prod state only.")
  }

  # Cloud SQL Query Insights check (Check 5 / Logging Layer 6)
  $insightsCfg = Get-JsonProp -Object $instSettings -Name "insightsConfig"
  $insightsEnabled = [bool](Get-JsonProp -Object $insightsCfg -Name "queryInsightsEnabled")
  $insightsTags = [bool](Get-JsonProp -Object $insightsCfg -Name "recordApplicationTags")
  $insightsClientIp = [bool](Get-JsonProp -Object $insightsCfg -Name "recordClientAddress")
  $insightsLen = Get-JsonProp -Object $insightsCfg -Name "queryStringLength"

  # Cloud Logging sinks check (Check 5 / Logging Layer 7)
  $sinksRes = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @(
    "logging", "sinks", "list",
    "--project=$NonProdProjectId",
    "--format=table(name,destination,filter)"
  )
  $sinksVerified = ($sinksRes.ExitCode -eq 0)
  Write-Host "`n  Project Cloud Logging Sinks:" -ForegroundColor Cyan
  if ($sinksVerified) {
    $sinksRes.Output | ForEach-Object { Write-Host "  $_" }
    $manualChecks.Add("Observability Layer 7 (Cloud Logging Sinks): Project-level sinks listed, but folder/organization aggregated sinks are outside project scope; confirm log access & retention cover only isolated non-prod personnel.")
  } else {
    Write-Warning "Failed listing Cloud Logging sinks for project '$NonProdProjectId'."
    $blockers.Add("Observability Layer 7 (Cloud Logging Sinks): Could not verify Cloud Logging sinks/destinations (exit $($sinksRes.ExitCode)).")
  }

  $nonProdAck = Read-Host "`nType CONFIRM-NONPROD to confirm '$InstanceConnectionName' is NON-PRODUCTION and distinct from '$KnownProdInstanceName'"
  if ($nonProdAck -ne "CONFIRM-NONPROD") {
    throw "PREFLIGHT BLOCKED: Operator did not confirm non-production instance designation."
  }

  # ===========================================================================
  # 4. Isolated Loopback Proxy + Read-Only SQL Checks on -d postgres (Checks 4, 6, 7, 8)
  # ===========================================================================
  Assert-GcloudAdcReady -AbortPrefix "PREFLIGHT BLOCKED"
  $proxyLaunch = Start-LoopbackCloudSqlProxy `
    -ProxyExe $proxyExe `
    -InstanceConnectionName $InstanceConnectionName `
    -Port $Port `
    -LogPrefix "samgrove_preflight" `
    -TempFiles $tempFiles `
    -AbortPrefix "PREFLIGHT BLOCKED"
  $proxyProc = $proxyLaunch.Process

  $env:PGHOST = "127.0.0.1"
  $env:PGPORT = "$Port"
  $AdminSecure = Read-Host -Prompt "Enter ai_studio_admin password for READ-ONLY preflight (hidden)" -AsSecureString
  if ($null -eq $AdminSecure -or $AdminSecure.Length -eq 0) {
    throw "PREFLIGHT BLOCKED: Empty ai_studio_admin password provided."
  }
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure

  # Check 8: ai_studio_admin & cluster role flags
  Write-Host "`n=== Check 8: Role Privilege Flags (Read-Only -d postgres) ===" -ForegroundColor Cyan
  $sqlRoles = @'
SELECT current_user, current_database(), version();
SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolcanlogin, rolreplication
FROM pg_roles
WHERE rolname IN ('ai_studio_admin', 'ai_studio_app_user', 'samgrove_app_runtime')
ORDER BY rolname;
'@
  $rolesRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlRoles
  $rolesRes.Output | ForEach-Object { Write-Host "  $_" }
  if ($rolesRes.ExitCode -ne 0) {
    throw "PREFLIGHT BLOCKED: Read-only role query failed (exit $($rolesRes.ExitCode))."
  }

  $sqlAdminFlags = @'
SELECT rolcreatedb::text || '|' || rolcreaterole::text || '|' || rolsuper::text || '|' || rolbypassrls::text
FROM pg_roles WHERE rolname = 'ai_studio_admin';
'@
  $adminFlagRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-A", "-t", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlAdminFlags
  if ($adminFlagRes.ExitCode -ne 0 -or $adminFlagRes.Output.Count -eq 0) {
    throw "PREFLIGHT BLOCKED: Could not inspect ai_studio_admin role flags."
  }
  $adminFlagParts = ("$($adminFlagRes.Output[0])").Trim() -split '\|'
  $createdbFlag = if ($adminFlagParts.Count -ge 1) { $adminFlagParts[0] } else { '<missing>' }
  $createroleFlag = if ($adminFlagParts.Count -ge 2) { $adminFlagParts[1] } else { '<missing>' }
  if ($adminFlagParts.Count -lt 4 -or $createdbFlag -ne 'true' -or $createroleFlag -ne 'true') {
    $blockers.Add("Check 8: ai_studio_admin requires rolcreatedb=true and rolcreaterole=true (got createdb=$createdbFlag, createrole=$createroleFlag).")
  }

  # Checks 6 & 7: Cluster-global role existence, flags, bidirectional memberships, default ACLs, databases & pg_shdepend
  Write-Host "`n=== Checks 6 & 7: samgrove_app_runtime Cluster-Global Role Safety & pg_shdepend ===" -ForegroundColor Cyan
  $sqlClusterInspect = @'
SELECT 'INHERITED_BY_RUNTIME|' || r.rolname AS detail
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.roleid
JOIN pg_roles u ON u.oid = m.member
WHERE u.rolname = 'samgrove_app_runtime';

SELECT 'MEMBER_OF_RUNTIME|' || u.rolname AS detail
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.roleid
JOIN pg_roles u ON u.oid = m.member
WHERE r.rolname = 'samgrove_app_runtime';

SELECT
  COALESCE(db.datname, '<cluster-global>') AS database_name,
  d.classid::regclass AS object_class,
  d.deptype,
  count(*) AS dependency_count
FROM pg_shdepend d
JOIN pg_roles r ON r.oid = d.refobjid
LEFT JOIN pg_database db ON db.oid = d.dbid
WHERE r.rolname = 'samgrove_app_runtime'
GROUP BY db.datname, d.classid, d.deptype
ORDER BY database_name;

SELECT datname, pg_catalog.pg_get_userbyid(datdba) AS owner
FROM pg_database
WHERE datistemplate = false
ORDER BY datname;
'@
  $clusterRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlClusterInspect
  $clusterRes.Output | ForEach-Object { Write-Host "  $_" }
  if ($clusterRes.ExitCode -ne 0) {
    throw "PREFLIGHT BLOCKED: Cluster dependency inspection failed."
  }

  $sqlRuntimeMeta = @'
SELECT
  (SELECT count(*) FROM pg_roles WHERE rolname = 'samgrove_app_runtime')::text
  || '|' || COALESCE((SELECT rolsuper::text || ',' || rolbypassrls::text || ',' || rolcreatedb::text || ',' || rolcreaterole::text || ',' || rolreplication::text || ',' || rolcanlogin::text FROM pg_roles WHERE rolname = 'samgrove_app_runtime'), 'NONE')
  || '|' || (SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = 'samgrove_app_runtime' OR r.rolname = 'samgrove_app_runtime')::text
  || '|' || (SELECT count(*) FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid WHERE r.rolname = 'samgrove_app_runtime')::text
  || '|' || (SELECT count(*) FROM pg_default_acl da JOIN pg_roles r ON r.oid = da.defaclrole WHERE r.rolname = 'samgrove_app_runtime')::text;
'@
  $runtimeMetaRes = Invoke-NativeSafe -FilePath "psql" -ArgumentList @("-X", "-A", "-t", "-h", $env:PGHOST, "-p", $env:PGPORT, "-U", "ai_studio_admin", "-d", "postgres", "-v", "ON_ERROR_STOP=1") -StdinText $sqlRuntimeMeta
  if ($runtimeMetaRes.ExitCode -ne 0 -or $runtimeMetaRes.Output.Count -eq 0) {
    throw "PREFLIGHT BLOCKED: Failed inspecting cluster-global samgrove_app_runtime metadata."
  }
  $rmParts = ("$($runtimeMetaRes.Output[0])").Trim() -split '\|'
  if ($rmParts.Count -lt 5) {
    throw "PREFLIGHT BLOCKED: Unexpected cluster role metadata response."
  }
  $runtimeRoleCount = [int]$rmParts[0]
  $runtimeFlagsRaw = $rmParts[1]
  $membershipCount = [int]$rmParts[2]
  $shdepCount = [int]$rmParts[3]
  $defaultAclCount = [int]$rmParts[4]

  if ($shdepCount -gt 0) {
    $blockers.Add("Check 7: samgrove_app_runtime has $shdepCount existing cluster dependencies in pg_shdepend (cross-database or shared object references exist).")
  }
  if ($membershipCount -gt 0) {
    $blockers.Add("Check 6: samgrove_app_runtime participates in $membershipCount pg_auth_members relationship(s) (role inheritance/membership not clean).")
  }
  if ($defaultAclCount -gt 0) {
    $blockers.Add("Check 7: samgrove_app_runtime owns $defaultAclCount pg_default_acl entry/entries in postgres DB.")
  }
  if ($runtimeRoleCount -gt 0) {
    $rf = $runtimeFlagsRaw -split ','
    if ($rf.Count -ge 5 -and ($rf[0] -eq 'true' -or $rf[1] -eq 'true' -or $rf[2] -eq 'true' -or $rf[3] -eq 'true' -or $rf[4] -eq 'true')) {
      $blockers.Add("Check 6: Existing samgrove_app_runtime has elevated cluster flags ($runtimeFlagsRaw).")
    } else {
      $manualChecks.Add("Checks 6 & 7 (Cluster-Global Role Exists): samgrove_app_runtime already exists on this cluster (flags=$runtimeFlagsRaw, pg_shdepend=$shdepCount). Zero pg_shdepend does NOT prove cluster-wide safety across other DBs or default ACLs; confirm cluster isolation and that future ALTER ROLE / REVOKE affects no sibling DB.")
    }
  } else {
    $manualChecks.Add("Checks 6 & 7 (Cluster-Global Scope): samgrove_app_runtime is currently absent (pg_shdepend=$shdepCount). Confirm no other workload on this instance reserves that role name, as PostgreSQL roles are cluster-global.")
  }

  # Check 4: Comprehensive PostgreSQL & Cloud Logging Observability Gate (8 Distinct Layers)
  Write-Host "`n=== Check 4: Eight-Layer PostgreSQL & Cloud Logging Observability Gate ===" -ForegroundColor Cyan
  $flagMap = Get-PostgresLoggingFlagMap -ErrorMessage "PREFLIGHT BLOCKED: Failed inspecting pg_settings logging flags."

  # Layer 1: PostgreSQL server statement logging
  if ($flagMap.ContainsKey('log_statement')) {
    if ($flagMap['log_statement'] -in @('ddl', 'mod', 'all')) {
      $blockers.Add("Observability Layer 1 (Statement Logging): log_statement=$($flagMap['log_statement']) can log DML binds or ALTER ROLE SCRAM verifiers.")
    }
  } else {
    $blockers.Add("Observability Layer 1 (Statement Logging): log_statement missing from pg_settings; cannot assume safe.")
  }

  # Layer 2: Duration & sampled statement logging
  if (-not $flagMap.ContainsKey('log_min_duration_statement')) {
    $blockers.Add("Observability Layer 1b (Duration Logging): log_min_duration_statement missing from pg_settings; cannot assume disabled.")
  } elseif ($flagMap['log_min_duration_statement'] -ne '-1') {
    $blockers.Add("Observability Layer 1b (Duration Logging): log_min_duration_statement=$($flagMap['log_min_duration_statement']) may log query text and `$1 binds.")
  }

  if (-not $flagMap.ContainsKey('log_min_duration_sample')) {
    $manualChecks.Add("Observability Layer 1c (Sampled Duration Logging): log_min_duration_sample missing from pg_settings; verify PG version / sampling flags manually.")
  } elseif ($flagMap['log_min_duration_sample'] -ne '-1') {
    $sampleRate = if ($flagMap.ContainsKey('log_statement_sample_rate')) { $flagMap['log_statement_sample_rate'] } else { '<unknown>' }
    $blockers.Add("Observability Layer 1c (Sampled Duration Logging): log_min_duration_sample=$($flagMap['log_min_duration_sample']) (sample_rate=$sampleRate) is active.")
  }

  # Layer 2 (Error logging & bind parameter truncation)
  $errStmt = if ($flagMap.ContainsKey('log_min_error_statement')) { $flagMap['log_min_error_statement'] } else { '<missing>' }
  $errVerb = if ($flagMap.ContainsKey('log_error_verbosity')) { $flagMap['log_error_verbosity'] } else { '<missing>' }
  $errParamLen = if ($flagMap.ContainsKey('log_parameter_max_length_on_error')) { $flagMap['log_parameter_max_length_on_error'] } else { '<missing>' }
  $stdParamLen = if ($flagMap.ContainsKey('log_parameter_max_length')) { $flagMap['log_parameter_max_length'] } else { '<missing>' }
  if ($errParamLen -eq '<missing>' -or $errStmt -eq '<missing>') {
    $blockers.Add("Observability Layer 1d (Error Parameter Logging): log_parameter_max_length_on_error ($errParamLen) or log_min_error_statement ($errStmt) missing from pg_settings.")
  } elseif ($errParamLen -ne '0' -and ($errStmt -notin @('fatal', 'panic'))) {
    $blockers.Add("Observability Layer 1d (Error Parameter Logging): log_parameter_max_length_on_error=$errParamLen with log_min_error_statement=$errStmt logs `$1 bind parameters on query failure.")
  }
  if ($stdParamLen -ne '0') {
    $manualChecks.Add("Observability Layer 1e (Parameter Max Length / Verbosity): log_parameter_max_length=$stdParamLen, log_error_verbosity=$errVerb; verify no logging trigger can emit `$1 binds or verbose DETAIL.")
  }

  # Layer 2b: pgAudit
  if ($flagMap.ContainsKey('cloudsql.enable_pgaudit') -and $flagMap['cloudsql.enable_pgaudit'] -eq 'on') {
    $pgAuditLog = if ($flagMap.ContainsKey('pgaudit.log')) { $flagMap['pgaudit.log'] } else { '<missing>' }
    $pgAuditParam = if ($flagMap.ContainsKey('pgaudit.log_parameter')) { $flagMap['pgaudit.log_parameter'] } else { '<missing>' }
    if ($pgAuditParam -ne 'off' -or ($pgAuditLog -ne 'none')) {
      $blockers.Add("Observability Layer 2 (pgAudit): cloudsql.enable_pgaudit=on with pgaudit.log='$pgAuditLog', pgaudit.log_parameter='$pgAuditParam'.")
    }
  } elseif (-not $flagMap.ContainsKey('cloudsql.enable_pgaudit')) {
    $manualChecks.Add("Observability Layer 2 (pgAudit): cloudsql.enable_pgaudit absent from pg_settings; independently confirm pgAudit is not loaded.")
  }

  # Layer 3: pg_stat_statements
  if (-not $flagMap.ContainsKey('pg_stat_statements.track')) {
    $manualChecks.Add("Observability Layer 3 (pg_stat_statements): pg_stat_statements.track absent from pg_settings; confirm stats extension status manually.")
  } elseif ($flagMap['pg_stat_statements.track'] -ne 'none') {
    $trackUtil = if ($flagMap.ContainsKey('pg_stat_statements.track_utility')) { $flagMap['pg_stat_statements.track_utility'] } else { 'unknown' }
    $manualChecks.Add("Observability Layer 3 (pg_stat_statements): track=$($flagMap['pg_stat_statements.track']), track_utility=$trackUtil (normalized DML hides `$1 binds, but utility DDL such as ALTER ROLE verifier strings may be retained).")
  }

  # Layer 4: Cloud SQL Query Insights
  if ($null -eq $insightsCfg) {
    $manualChecks.Add("Observability Layer 4 (Cloud SQL Query Insights): settings.insightsConfig omitted/unavailable in describe JSON; verify Query Insights state in Cloud Console.")
  } elseif ($insightsEnabled) {
    $manualChecks.Add("Observability Layer 4 (Cloud SQL Query Insights): queryInsightsEnabled=true (recordApplicationTags=$insightsTags, recordClientAddress=$insightsClientIp, queryStringLength=$insightsLen); confirm isolated non-prod retention.")
  }

  # Layer 5-8: Project sinks, Folder/Org aggregated sinks, Logging IAM permissions, Log retention & access
  $manualChecks.Add("Observability Layers 6-8 (External Cloud Logging Verification): Independently verify (a) folder and organization aggregated sinks, (b) Cloud Logging IAM permissions (e.g. logging.viewer / privateLogViewer / sql.viewer), and (c) log bucket retention and access controls. pg_settings alone never proves logging safety.")

  $preflightCompleted = $true

  Write-Host "`n=============================================================================" -ForegroundColor Cyan
  Write-Host "PREFLIGHT READ-ONLY SUMMARY FOR: $InstanceConnectionName" -ForegroundColor Cyan
  Write-Host "=============================================================================" -ForegroundColor Cyan
  if ($manualChecks.Count -gt 0) {
    Write-Host "`nManual Confirmations Required:" -ForegroundColor Yellow
    $manualChecks | ForEach-Object { Write-Host "  [MANUAL CONFIRMATION] $_" -ForegroundColor Yellow }
  }
  if ($blockers.Count -gt 0) {
    Write-Host "`nHard Blockers Detected:" -ForegroundColor Red
    $blockers | ForEach-Object { Write-Host "  [BLOCKED] $_" -ForegroundColor Red }
    throw "OPERATOR PREFLIGHT BLOCKED: Resolve $($blockers.Count) blocker(s) above before considering staging rehearsal."
  } elseif ($manualChecks.Count -gt 0) {
    Write-Host "`nDECISION: OPERATOR PREFLIGHT INCOMPLETE / MANUAL CONFIRMATION REQUIRED (Check 4 & cluster gates unverified)." -ForegroundColor Yellow
    Write-Host "Do NOT run migrations or rehearsal without explicit verification of every manual item above and explicit authorization." -ForegroundColor Yellow
    exit 2
  } else {
    Write-Host "`nDECISION: OPERATOR PREFLIGHT INCOMPLETE - EXTERNAL LOGGING & ROLE VERIFICATION STILL REQUIRED." -ForegroundColor Yellow
    exit 2
  }
} finally {
  Invoke-StagingRlsCleanup `
    -OriginalEnvState $originalEnvState `
    -TrackedEnvVars $trackedEnvVars `
    -AdminSecure $AdminSecure `
    -ProxyProcess $proxyProc `
    -TempFiles $tempFiles `
    -CleanupFailures $cleanupFailures
  $AdminSecure = $null

  # 6. Surface cleanup failures without masking any original try exception
  if ($cleanupFailures.Count -gt 0) {
    $cleanupSummary = "PREFLIGHT CLEANUP INCOMPLETE: " + ($cleanupFailures -join " | ")
    Write-Error $cleanupSummary -ErrorAction Continue
    if ($preflightCompleted) {
      throw $cleanupSummary
    }
  } else {
    Write-Host "Preflight cleanup verified (env vars restored, SecureString disposed, proxy PID stopped, temp files & history cleared)." -ForegroundColor Green
  }
}
