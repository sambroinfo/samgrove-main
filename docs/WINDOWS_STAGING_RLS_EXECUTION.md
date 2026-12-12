# SAMGROVE — Windows PowerShell 5.1 Manual Staging RLS Execution Guide (Remediated)

> **Critical Safety & Environment Boundaries**
> - **Staging-Only Target:** Every command in this runbook targets a **disposable database named `samgrove_rls_staging`** on an isolated non-production Cloud SQL instance.
> - **NEVER** run `DROP DATABASE`, `0000`–`0002` migrations, `seedData.ts`, or rollback scripts against `cloud_sql_development_database` or any production database during this rehearsal.
> - **NEVER** set `SAMGROVE_RLS_ENFORCED=true` permanently in local `.env*` files or on live Cloud Run services before staging passes and Secret Manager secrets are provisioned.
> - **NEVER** print, log, pass via CLI `-v`/arguments, commit to Git, or reuse staging secrets/passwords in production.
> - **Check 4 Gate (Server-Side Logging):** Hidden input, stdin piping, and `$1` bind parameters do **not** alone prevent Cloud SQL server logs from recording query text or parameters. You **must** inspect Cloud SQL logging/audit flags (Section 2.3) before provisioning any secret.
> - **Global Cleanup & Failure Preservation:** All rehearsal steps run inside **one outer `try { ... } finally { ... }`** boundary (automated via `scripts\Invoke-StagingRlsRehearsal.ps1` or the inline wrapper below). On any failure, credentials, env vars, temporary files, and the rehearsal-owned `cloud-sql-proxy` PID are cleaned up, while `samgrove_rls_staging` is **preserved** (never auto-dropped on exception) so you can inspect diagnostics.

---

## 0. Lifecycle Stages, Prerequisites & Execution Order

Do not collapse these stages together:

| Stage | Purpose | Modifies DB / Cloud? | Entry Point |
| :--- | :--- | :--- | :--- |
| **1. Offline Readiness & Parser Gate** | Verify Windows PowerShell 5.1 runtime, required files, pure 7-bit ASCII/no-BOM, PS 5.1 AST parse on all `.ps1` scripts, isolated synthetic tests against actual preflight AST functions, live `SAMGROVE_RLS_ENFORCED` unset guard, and offline Node/TS checks. | **No** (100% offline; zero PG/GCP calls) | `scripts\Verify-StagingRlsReadiness.ps1` |
| **2. Read-Only Operator Preflight** | Inspect workstation tools, clean Git tree, shell env & `.env*` files (names/reasons only), non-prod Cloud SQL instance metadata, backups, 8-layer observability gate, `ai_studio_admin` flags, and cluster-global `samgrove_app_runtime` safety (`-d postgres` `SELECT`-only). | **Read-only** (`-d postgres` + `gcloud describe/sinks`) | `scripts\Test-StagingRlsPreflight.ps1` |
| **3. Operator Authorization & Manual Sign-Off** | Review every `[MANUAL CONFIRMATION]` item (especially Layers 6–8 folder/org sinks, Logging IAM, retention, and cluster-global role isolation) and obtain explicit operator approval before staging rehearsal. | **Human Gate** | Explicit approval required |
| **4. Staging Provisioning, Migration & Validation** | Launch loopback proxy, create disposable `samgrove_rls_staging`, apply `0000` -> `0001` -> `$1` HMAC -> seed -> `0002` -> SCRAM-SHA-256, run Checks 1–8 as `samgrove_app_runtime` + E2E smoke test. | **Staging DB only** (`samgrove_rls_staging`) | `scripts\Invoke-StagingRlsRehearsal.ps1` |
| **5. Ordered Rollback & Cleanup** | Execute `0002_down` -> verify `samgrove_app_runtime` lockout -> execute `0001_down` -> drop `samgrove_rls_staging` only on success (`-DropDatabaseOnSuccess`), while restoring `PG*` env vars and stopping tracked proxy PID in `finally`. | **Staging DB only** | Inside `Invoke-StagingRlsRehearsal.ps1` |
| **6. Production Cutover** | Separate future change window (Section 9): backup, Secret Manager provisioning, `0001`/`0002`, staged Cloud Run revision with `SQL_USER=samgrove_app_runtime` and `SAMGROVE_RLS_ENFORCED=true`. | **Out of staging scope** | Separate change window |

### 0.1 Prerequisites (Windows Workstation & GCP / PostgreSQL Access)

Before starting Stage 1 or Stage 2, confirm:
- **OS & Shell:** Windows 10/11 running **Windows PowerShell 5.1** (`powershell.exe`, `PSEdition = Desktop`).
- **Local Binaries on `PATH`:** `node` (v20+), `npm`, `node`, `psql` (PostgreSQL client tools), `gcloud`, `git`, and `cloud-sql-proxy.exe` (on `PATH` or repository root).
- **Dependencies Installed:** Install full local dependencies (including `devDependencies` such as `typescript` for `tsc` and `tsx@^4.23.15`) using `bun install --frozen-lockfile` (matching `bun.lock`) or `npm install` (this repository uses `bun.lock` rather than `package-lock.json`, so `npm ci` will not run without generating a lockfile; if using `npm install`, ensure `git status --short` stays clean with zero untracked `package-lock.json`, `.env*`, or temp artifacts before preflight).
- **GCP & Database Authority (Stages 2 & 4 only):** Active `gcloud auth application-default login` with read access (`cloudsql.instances.get`, `logging.sinks.list`) on the non-production project, plus `ai_studio_admin` credentials (`rolcreatedb = true`, `rolcreaterole = true`) on an **isolated non-production** Cloud SQL instance.

### 0.2 Step 1 — Run Single-Command Offline Windows Readiness Verification (`scripts\Verify-StagingRlsReadiness.ps1`)

Run this **first** on Windows PowerShell 5.1. It exits nonzero on any failure, makes zero database/cloud connections, reads no real `.env*` secrets, and leaves user environment variables and files unchanged:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Verify-StagingRlsReadiness.ps1
```

This single command verifies Windows PowerShell 5.1 runtime, repo file completeness, pure 7-bit ASCII/BOM-free encoding, AST parsing on all `.ps1` scripts, isolated synthetic tests executed directly against the `Test-StagingRlsEnvEntries` and `Test-StagingRlsDotEnvLines` AST functions from `Test-StagingRlsPreflight.ps1`, live `SAMGROVE_RLS_ENFORCED` unset/disabled safety, `node --check`, offline unit tests, and `tsc --noEmit`.

### 0.3 Step 2 — Mandatory Read-Only Preflight (`scripts\Test-StagingRlsPreflight.ps1`)

Only after `Verify-StagingRlsReadiness.ps1` outputs `READINESS_VERIFICATION_PASS` (exit code `0`) and operator preflight is authorized, execute `scripts\Test-StagingRlsPreflight.ps1` in Windows PowerShell 5.1 (`powershell.exe`). It checks local tools, npm dependencies, clean Git state, sensitive env/`.env*` entries (without printing values), Cloud SQL non-production metadata, backups, the 8-layer PostgreSQL/Cloud Logging observability gate, cluster-global `samgrove_app_runtime` role safety (`pg_roles`, `pg_auth_members`, `pg_shdepend`, `pg_default_acl`), and `ai_studio_admin` role flags, while capturing and restoring pre-existing `PGHOST`/`PGPORT`/`PGPASSWORD`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-StagingRlsPreflight.ps1 `
  -NonProdProjectId "<NONPROD_PROJECT_ID>" `
  -Region "<REGION>" `
  -NonProdInstanceName "<NONPROD_INSTANCE>" `
  -KnownProdInstanceName "<KNOWN_PROD_INSTANCE_NAME>"
```

*(Preflight is strictly read-only against `-d postgres`, exits `2` when manual Check 4 Layers 6–8 and cluster-global role isolation require confirmation, fails closed on any blocker or cleanup error, and never authorizes migrations automatically.)*

### 0.4 Stop Conditions & Staging Rehearsal Execution (`scripts\Invoke-StagingRlsRehearsal.ps1`)

**Mandatory Stop Conditions (abort immediately if any hold):**
- `Verify-StagingRlsReadiness.ps1` exits nonzero, or `Test-StagingRlsPreflight.ps1` reports any `[BLOCKED]` finding or fails cleanup.
- Target project/instance names match production, match `-KnownProdInstanceName`, carry `env=prod`/`production` labels, or `connectionName` mismatches.
- Any unresolved Check 4 logging/sink/IAM/retention risk or cluster-global dependency (`pg_shdepend`, `pg_auth_members`, `pg_default_acl`) exists without explicit isolated non-prod sign-off.
- Local loopback port `5432` (or custom `-Port`) is already listening, `git status --short` is dirty, or pre-existing `.env*`/shell credentials remain uncleared.

Once preflight has zero blockers, all manual confirmations (especially Check 4 Layers 6–8 and cluster isolation) are signed off, and staging rehearsal authorization is granted, execute the rehearsal in either of two ways:

1. **Recommended — Validated Single-Boundary Script (`scripts\Invoke-StagingRlsRehearsal.ps1`):**
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-StagingRlsRehearsal.ps1 `
     -InstanceConnectionName "<NONPROD_PROJECT_ID>:<REGION>:<NONPROD_INSTANCE>" `
     -DropDatabaseOnSuccess
   ```
   *(If server logging flags such as `log_statement`, `log_parameter_max_length_on_error`, or `pgaudit.*` are active or missing, the script aborts at the Check 4 gate unless you verify the target is an isolated non-production instance, confirm external Cloud Logging layers 6–8, and intentionally pass `-AllowLoggedStagingSecrets`.)*

2. **Interactive Copy-Paste Mode:** Follow Sections 1–8 inside the **single outer `try { ... } finally { ... }`** harness defined in Section 2 and closed in Section 8, using `scripts\staging-rls-provision.mjs` for parameterized HMAC seeding and client-side SCRAM-SHA-256 verifier assignment.

> **Rollback Order Rule:** Always drain runtime traffic / lock out `samgrove_app_runtime` via `drizzle\rollback\0002_least_privilege_runtime_role_down.sql` **BEFORE** executing `drizzle\rollback\0001_rls_policies_down.sql` so `samgrove_app_runtime` can never query unprotected tables while RLS is disabled.

---

## 1. Windows PowerShell 5.1 Environment & Tool Pre-Flight

Run all commands in **Windows PowerShell 5.1** (`powershell.exe`) from the repository root (`Test-Path drizzle\0000_baseline_schema.sql` must be `$true`).

### 1.1 Verify PowerShell 5.1, Clean UTF-8 Stdin, and Disable Disk History

```powershell
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path "drizzle\0000_baseline_schema.sql") -or -not (Test-Path "scripts\staging-rls-provision.mjs")) {
  throw "ABORT: Run from repository root containing drizzle\0000_baseline_schema.sql and scripts\staging-rls-provision.mjs."
}

$PSVersionTable.PSVersion
# Confirm Major = 5, Minor = 1 (also compatible with PowerShell 7+)

# Ensure piped stdin to psql.exe, node, and tsx uses UTF-8 without BOM
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

# Prevent this staging session from persisting command history to disk
if (Get-Module -Name PSReadLine) {
  if ((Get-Command Set-PSReadLineOption).Parameters.ContainsKey("HistorySaveStyle")) {
    Set-PSReadLineOption -HistorySaveStyle SaveNothing
  } else {
    Write-Warning "Older PSReadLine module detected; avoid typing literal secrets into commands."
  }
}
```

### 1.2 Check Required Tools & Verify Local Port Availability

```powershell
node -v
npm -v
node -e "['pg','drizzle-orm','express','zod','tsx'].forEach((m)=>require.resolve(m)); console.log('NPM_DEPS_OK');"
node .\node_modules\tsx\dist\cli.mjs --version

$psqlCmd = Get-Command psql -ErrorAction SilentlyContinue
if (-not $psqlCmd) {
  throw "psql.exe not found on PATH. Add PostgreSQL\18\bin to PATH."
}
$psqlCmd.Source
psql --version

$proxyCmd = Get-Command cloud-sql-proxy, cloud-sql-proxy.exe, cloud_sql_proxy.exe -ErrorAction SilentlyContinue | Select-Object -First 1
$proxyExe = if ($proxyCmd) {
  $proxyCmd.Source
} elseif (Test-Path ".\cloud-sql-proxy.exe") {
  (Resolve-Path ".\cloud-sql-proxy.exe").Path
} else {
  throw "cloud-sql-proxy.exe not found on PATH or repo root."
}
& $proxyExe --version

if (-not (Get-Command gcloud -ErrorAction SilentlyContinue)) {
  throw "gcloud CLI not found on PATH."
}
gcloud --version

# Fail closed if port 5432 is already in use (avoid connecting to a local PG service by mistake)
$Port = 5432
$existingListener = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
if ($existingListener.Count -gt 0) {
  throw "ABORT: Local port $Port is already listening (PID $($existingListener[0].OwningProcess)). Stop it or choose `$Port = 5433."
}
```

> **Port Note:** `src/db/index.ts` uses `PGPORT` (default `5432`) when `SQL_HOST` is set. If you change `$Port = 5433`, ensure both `cloud-sql-proxy --port 5433` and `$env:PGPORT = "5433"` match across all steps.

---

## 2. Global `try { ... } finally { ... }` Lifecycle, Isolated Proxy & Server Logging Inspection

Start **all** proxy, database, migration, verification, and rollback actions inside **one outer `try { ... } finally { ... }`** block so any error anywhere (proxy startup, DB creation, `0000`–`0002`, secret/SCRAM provisioning, Checks 1–8, smoke test, or rollback) still triggers global cleanup without dropping `samgrove_rls_staging`.

### 2.1 Initialize Outer Lifecycle State & Helper Functions

```powershell
$INSTANCE_CONNECTION_NAME = "<NONPROD_PROJECT_ID>:<REGION>:<NONPROD_INSTANCE>"
if ($INSTANCE_CONNECTION_NAME -notmatch '^[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]+$') {
  throw "ABORT: Replace <NONPROD_PROJECT_ID>:<REGION>:<NONPROD_INSTANCE> with an isolated non-prod Cloud SQL instance connection name."
}

$proxyProc = $null
$AdminSecure = $null
$tempFiles = New-Object System.Collections.Generic.List[string]
$cleanupFailures = New-Object System.Collections.Generic.List[string]
$rehearsalSucceeded = $false
$proxyErrLog = $null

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
    throw "ABORT: Missing SQL file: $SqlRelativePath"
  }
  $psqlPath = $SqlRelativePath -replace '\\', '/'
  @"
DO `$`$
BEGIN
  IF current_database() <> 'samgrove_rls_staging' THEN
    RAISE EXCEPTION 'ABORT: Connected to %, expected samgrove_rls_staging', current_database();
  END IF;
END `$`$;
\i $psqlPath
"@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) {
    throw "SQL file execution failed: $SqlRelativePath (exit $LASTEXITCODE)"
  }
}

function Invoke-NegativePsqlCheck {
  param(
    [Parameter(Mandatory = $true)][string]$SqlInput,
    [Parameter(Mandatory = $true)][string]$Description,
    [string]$User = "samgrove_app_runtime"
  )
  Assert-LoopbackTarget
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    Write-Host "Running denied check: $Description" -ForegroundColor Cyan
    $SqlInput | & psql -X -h $env:PGHOST -p $env:PGPORT -U $User -d samgrove_rls_staging -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -eq 0) {
      throw "SECURITY FAILURE: Statement unexpectedly succeeded ($Description)."
    }
  } finally {
    $ErrorActionPreference = $prevEap
  }
}

# OUTER LIFECYCLE BOUNDARY — closes in Section 8
try {
```

### 2.2 Start Dedicated Loopback Cloud SQL Auth Proxy & Verify `ai_studio_admin`

*(Continuing inside the outer `try {` block)*

```powershell
  # Verify ADC token without printing it
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    & gcloud auth application-default print-access-token 2>$null | Out-Null
    $adcExit = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEap
  }
  if ($adcExit -ne 0) {
    & gcloud auth application-default login
    if ($LASTEXITCODE -ne 0) { throw "gcloud ADC login failed." }
  }

  $runSuffix = "{0}_{1}" -f $PID, ([guid]::NewGuid().ToString("N").Substring(0, 8))
  $proxyOutLog = Join-Path $env:TEMP "samgrove_proxy_out_${runSuffix}.log"
  $proxyErrLog = Join-Path $env:TEMP "samgrove_proxy_err_${runSuffix}.log"
  $tempFiles.Add($proxyOutLog)
  $tempFiles.Add($proxyErrLog)

  # Track ONLY this proxy PID so outer finally stops only the proxy started by this runbook
  $proxyProc = Start-Process -FilePath $proxyExe `
    -ArgumentList @($INSTANCE_CONNECTION_NAME, "--address", "127.0.0.1", "--port", "$Port") `
    -RedirectStandardOutput $proxyOutLog `
    -RedirectStandardError $proxyErrLog `
    -PassThru `
    -NoNewWindow

  $proxyReady = $false
  for ($i = 0; $i -lt 50; $i++) {
    $proxyProc.Refresh()
    if ($proxyProc.HasExited) {
      throw "ABORT: cloud-sql-proxy exited early (code $($proxyProc.ExitCode))."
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
  if (-not $proxyReady) { throw "ABORT: Timed out waiting for Cloud SQL Auth Proxy on 127.0.0.1:$Port." }

  $env:PGHOST = "127.0.0.1"
  $env:PGPORT = "$Port"
  $AdminSecure = Read-Host -Prompt "Enter ai_studio_admin password (hidden)" -AsSecureString
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure

  @'
SELECT current_user, current_database(), version();
SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole
FROM pg_roles
WHERE rolname IN ('ai_studio_admin', 'ai_studio_app_user', 'samgrove_app_runtime');
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d postgres -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Admin role verification failed." }
```

### 2.3 Check 4 Gate — Inspect All 8 Observability Layers & Cluster-Global Role Safety BEFORE Generating Secrets

Before generating or sending any secret or verifier to PostgreSQL, distinguish and inspect all **eight** server-side and Cloud Logging recording layers:

| Layer | PostgreSQL / Cloud SQL / GCP Controls | What It Can Capture | Gate Requirement |
| :--- | :--- | :--- | :--- |
| **1. PostgreSQL Server Logging Settings** | `log_statement`, `log_min_duration_statement`, `log_min_duration_sample`, `log_statement_sample_rate`, `log_min_error_statement`, `log_error_verbosity`, `log_parameter_max_length`, `log_parameter_max_length_on_error` | `ddl` logs `ALTER ROLE ... WITH PASSWORD ...`. `mod`/`all`, duration thresholds, sampling, or error parameter logging (`log_parameter_max_length_on_error != 0`) log SQL text and `$1` bind values. | Staging uses `$1` bind for HMAC + **SCRAM-SHA-256 verifier** for `ALTER ROLE`; missing or active `pg_settings` flags must block. |
| **2. pgAudit** | `cloudsql.enable_pgaudit`, `pgaudit.log`, `pgaudit.log_parameter`, `pgaudit.log_statement_once` | Logs audited `ROLE`/`DDL`/`WRITE`/`READ`/`FUNCTION` statements; `pgaudit.log_parameter = on` captures bind parameter values. | Confirm `cloudsql.enable_pgaudit` is off or verify `pgaudit.log = none` and `pgaudit.log_parameter = off`. |
| **3. `pg_stat_statements`** | `pg_stat_statements.track`, `pg_stat_statements.track_utility` | Normalizes DML binds (`$1`), but utility DDL (`ALTER ROLE`) strings may be retained verbatim depending on engine normalization. | Confirm utility tracking/access is isolated to non-prod. |
| **4. Cloud SQL Query Insights** | `settings.insightsConfig` (`queryInsightsEnabled`, `recordApplicationTags`, `recordClientAddress`, `queryStringLength`) | Captures normalized query performance telemetry and tags/client IP metadata in GCP Monitoring/Insights. | Inspect `gcloud sql instances describe` and confirm isolated non-prod retention. |
| **5. Project-Level Cloud Logging Sinks** | `gcloud logging sinks list --project=<NONPROD_PROJECT_ID>` | Routes Cloud SQL PostgreSQL logs to buckets, BigQuery, Pub/Sub, or Cloud Storage. | Verify every project sink destination & filter stays inside non-prod boundaries. |
| **6. Folder / Organization Aggregated Sinks** | `gcloud logging sinks list --folder=...` / `--organization=...` | Parent folder or organization aggregated sinks can export project logs outside project visibility! | **Must be independently verified** by an org/folder logging admin; cannot be verified from project scope alone. |
| **7. Logging IAM Permissions** | IAM `roles/logging.viewer`, `roles/logging.privateLogViewer`, `roles/cloudsql.viewer` | Determines who can read PostgreSQL server logs exported to Cloud Logging. | Independently audit project and inherited folder/org IAM bindings. |
| **8. Log Retention & Access** | Cloud Logging bucket retention (`_Default`, `_Required`, custom buckets) & destination ACLs | Retains logged error statements, DDL metadata, or historical query text for 30–400+ days. | Confirm non-prod retention policy and access controls before provisioning any secret. |

> **Important Truthfulness Rule:** Neither `psql` stdin piping, `Read-Host -AsSecureString`, `$env:*`, `pg_settings`, nor Node `pg` `$1` bind parameters prove logging safety on their own. **Check 4 MUST remain `BLOCKED` until all 8 layers above are independently verified**, and a zero `pg_shdepend` count alone does **not** prove cluster-global role safety (`samgrove_app_runtime` is cluster-global across all databases on the instance):

```powershell
  # Inspect Cloud SQL instance flags & insights config using $INSTANCE_CONNECTION_NAME
  $connParts = $INSTANCE_CONNECTION_NAME -split ':'
  & gcloud sql instances describe $connParts[2] --project=$connParts[0] `
    --format="yaml(settings.databaseFlags,settings.insightsConfig,databaseVersion,region)"
  if ($LASTEXITCODE -ne 0) { throw "Failed describing Cloud SQL instance." }

  & gcloud logging sinks list --project=$connParts[0] --format="table(name,destination,filter)"
  if ($LASTEXITCODE -ne 0) { throw "Failed listing project Cloud Logging sinks." }

  # Inspect active PostgreSQL server settings directly from pg_settings (scalar here-string)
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
  $loggingFlagsRaw = @($sqlLoggingFlags | & psql -X -A -t -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d postgres -v ON_ERROR_STOP=1)
  if ($LASTEXITCODE -ne 0) { throw "Failed inspecting pg_settings logging flags." }
  $loggingFlagsRaw | ForEach-Object { Write-Host "  $_" }

  # Cluster-global role check: ensure samgrove_app_runtime has no memberships, default ACLs, or pg_shdepend refs
  $sqlSharedDeps = @'
SELECT count(*) FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid WHERE r.rolname = 'samgrove_app_runtime';
'@
  $sharedDeps = @($sqlSharedDeps | & psql -X -A -t -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d postgres -v ON_ERROR_STOP=1)
  if ($LASTEXITCODE -ne 0) { throw "Failed checking pg_shdepend." }
  if ([int](("$($sharedDeps | Select-Object -First 1)").Trim()) -gt 0) {
    throw "ABORT: samgrove_app_runtime already has dependencies in pg_shdepend on this cluster. Use an isolated non-prod instance."
  }

  # Mandatory manual confirmation gate: pg_settings & pg_shdepend=0 never replace external sink/IAM/retention & cluster isolation checks
  $flagMap = @{}
  foreach ($line in $loggingFlagsRaw) {
    if ("$line" -match '^([^=]+)=(.*)$') { $flagMap[$Matches[1]] = $Matches[2].Trim() }
  }
  $riskyLogging = @()
  if (-not $flagMap.ContainsKey('log_statement') -or $flagMap['log_statement'] -in @('ddl', 'mod', 'all')) {
    $lsVal = if ($flagMap.ContainsKey('log_statement')) { $flagMap['log_statement'] } else { '<missing>' }
    $riskyLogging += "log_statement=$lsVal"
  }
  if (-not $flagMap.ContainsKey('log_min_duration_statement') -or $flagMap['log_min_duration_statement'] -ne '-1') {
    $lmdsVal = if ($flagMap.ContainsKey('log_min_duration_statement')) { $flagMap['log_min_duration_statement'] } else { '<missing>' }
    $riskyLogging += "log_min_duration_statement=$lmdsVal"
  }
  if ($flagMap.ContainsKey('log_min_duration_sample') -and $flagMap['log_min_duration_sample'] -ne '-1') {
    $riskyLogging += "log_min_duration_sample=$($flagMap['log_min_duration_sample'])"
  }
  if (
    -not $flagMap.ContainsKey('log_parameter_max_length_on_error') -or
    ($flagMap['log_parameter_max_length_on_error'] -ne '0' -and (-not $flagMap.ContainsKey('log_min_error_statement') -or $flagMap['log_min_error_statement'] -notin @('fatal', 'panic')))
  ) {
    $errLevel = if ($flagMap.ContainsKey('log_min_error_statement')) { $flagMap['log_min_error_statement'] } else { '<missing>' }
    $errLen = if ($flagMap.ContainsKey('log_parameter_max_length_on_error')) { $flagMap['log_parameter_max_length_on_error'] } else { '<missing>' }
    $riskyLogging += "log_parameter_max_length_on_error=$errLen (log_min_error_statement=$errLevel)"
  }
  if ($flagMap.ContainsKey('cloudsql.enable_pgaudit') -and $flagMap['cloudsql.enable_pgaudit'] -eq 'on') {
    $paParam = if ($flagMap.ContainsKey('pgaudit.log_parameter')) { $flagMap['pgaudit.log_parameter'] } else { '<missing>' }
    $paLog = if ($flagMap.ContainsKey('pgaudit.log')) { $flagMap['pgaudit.log'] } else { '<missing>' }
    if ($paParam -ne 'off' -or $paLog -ne 'none') {
      $riskyLogging += "pgaudit(log=$paLog,log_parameter=$paParam)"
    }
  }
  if ($riskyLogging.Count -gt 0) {
    Write-Warning ("Server logging flags may capture parameters or SCRAM verifiers (" + ($riskyLogging -join ", ") + ").")
  }
  Write-Warning "Confirm Check 4 Layers 1-8 (including folder/org sinks, logging IAM, and log retention) AND cluster-global role isolation before continuing."
  $ack = Read-Host "Type NONPROD-LOG-ACK only after verifying isolated non-production observability & role isolation"
  if ($ack -ne "NONPROD-LOG-ACK") { throw "Aborted at Check 4 observability & cluster isolation gate." }
```

---

## 3. Create & Verify the Disposable Staging Database (`samgrove_rls_staging`)

*(Continuing inside the outer `try {` block)*

```powershell
  Assert-LoopbackTarget
  $StagingDb = "samgrove_rls_staging"
  if ($StagingDb -ne "samgrove_rls_staging") { throw "ABORT: Unexpected database target." }

  @'
DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'ABORT: Control DB must be postgres, got %', current_database();
  END IF;
END $$;
DROP DATABASE IF EXISTS samgrove_rls_staging;
CREATE DATABASE samgrove_rls_staging OWNER ai_studio_admin;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d postgres -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Failed creating samgrove_rls_staging." }

  @'
SELECT current_database() AS db_name,
       (SELECT count(*) FROM pg_tables WHERE schemaname = 'public') AS initial_public_tables;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Failed verifying samgrove_rls_staging initial state." }
  # Expected: db_name = samgrove_rls_staging, initial_public_tables = 0
```

---

## 4. Generate Unique Staging-Only Secrets with Node.js `crypto`

Staging secrets are generated purely in memory for this single rehearsal and **must never** be printed, persisted to files, or reused in production:

```powershell
  $env:STAGING_RLS_SECRET = (& node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))").Trim()
  $env:STAGING_RUNTIME_PASSWORD = (& node -e "process.stdout.write(require('node:crypto').randomBytes(24).toString('hex'))").Trim()

  if ($env:STAGING_RLS_SECRET -notmatch '^[0-9a-f]{64}$') {
    throw "Failed generating valid 64-char hex STAGING_RLS_SECRET."
  }
  if ($env:STAGING_RUNTIME_PASSWORD -notmatch '^[0-9a-f]{48}$') {
    throw "Failed generating valid 48-char hex STAGING_RUNTIME_PASSWORD."
  }
  Write-Host "Staging secrets generated in memory (hidden; lengths verified)." -ForegroundColor Green
```

### Complete Audit of Secret & Credential Touchpoints Across SQL Operations

| Operation | Mechanism Used | What Travels in SQL Text / Wire | Residual Server-Log Exposure |
| :--- | :--- | :--- | :--- |
| **Step 5.3 — `signing_secrets`** | `scripts\staging-rls-provision.mjs seed-hmac-secret` (Node `pg` `$1` bind parameter inside `BEGIN ... COMMIT` + `current_database()` assertion) | Normalized SQL `VALUES (1, $1)`; secret sent as binary/text bind parameter, never literal SQL | If `log_statement = 'mod'|'all'`, `log_min_duration_statement >= 0`, `pgaudit.log_parameter = on`, or error detail (`log_parameter_max_length_on_error != 0`) triggers, `$1` bind value can appear in server logs. |
| **Step 5.5 — `samgrove_app_runtime` password** | `scripts\staging-rls-provision.mjs set-runtime-scram-password` (computes RFC 5802 `SCRAM-SHA-256$4096:...` verifier client-side in Node `crypto`) | `ALTER ROLE samgrove_app_runtime WITH PASSWORD 'SCRAM-SHA-256$...'` (zero plaintext password in SQL text) | PostgreSQL DDL forbids `$1` binds, so the SCRAM verifier string appears in DDL text if `log_statement = 'ddl'|'all'` or `pgaudit.log = 'role'|'ddl'|'all'`. Cannot authenticate as client without inverting SHA-256/`PBKDF2`, but still treated as sensitive auth metadata. |
| **Authentication (`psql` / `pg`)** | `PGPASSWORD` / `SQL_PASSWORD` via SCRAM-SHA-256 SASL handshake | Challenge-response proof only (password never sent in SQL text) | Not recorded in SQL query logs. |
| **Checks 4c/4d, Step 5.4, Check 7 (`authorize_tx_context`, `sync_authenticated_user`)** | Extended query `$1..$6` passing 16-byte single-use nonce + 64-hex-char HMAC tag (`±60s` TTL) | Master `SAMGROVE_RLS_CONTEXT_SECRET` never leaves Node process; only per-tx signature & nonce sent | Logged only as ephemeral replay-blocked proof if `log_statement = 'all'` or `pgaudit.log_parameter = on`. |
| **Step 5.4 (`ensurePlatformSeeded`) & Check 7** | Representative demo fixtures (`SGLIC-BIKRIBOLT-2026-PADMA01`, `samgrove-txt-verify-*`, mock `owner-tok`/`alice-tok` in local Express only) | Public sample/fixture values only; zero production credentials | None (no production secrets involved). |

---

## 5. Apply Migrations in Exact Order (`0000` -> `0001` -> Secret -> Seed -> `0002`)

Every SQL script is executed via `Invoke-StagingSqlFile`, which embeds `IF current_database() <> 'samgrove_rls_staging' THEN RAISE EXCEPTION ...` **in the exact same `psql` session immediately before `\i drizzle/...sql`** under `-v ON_ERROR_STOP=1`.

### Step 5.1 — Baseline Schema (`drizzle/0000_baseline_schema.sql`)

```powershell
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\0000_baseline_schema.sql"

  @'
SELECT
  (SELECT count(*) FROM pg_tables WHERE schemaname = 'public') AS table_count,
  (SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND connamespace = 'public'::regnamespace) AS fk_count,
  (SELECT count(*) FROM pg_indexes WHERE schemaname = 'public') AS idx_count;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Baseline verification failed." }
  # Expected: table_count = 27, fk_count = 31
```

### Step 5.2 — Row-Level Security & Signed Gatekeeper (`drizzle/0001_rls_policies.sql`)

```powershell
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\0001_rls_policies.sql"

  @'
SELECT
  count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity) AS forced_rls_tables,
  (SELECT count(*) FROM pg_policies WHERE schemaname = 'public') AS policy_count,
  EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'samgrove_security') AS has_security_schema
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r';
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "RLS verification failed." }
  # Expected: forced_rls_tables = 27, policy_count = 108, has_security_schema = true
```

### Step 5.3 — Provision HMAC Signing Secret via Parameterized Node `pg` (`$1`)

```powershell
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_PORT = $env:PGPORT
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "ai_studio_admin"
  $env:SQL_PASSWORD = $env:PGPASSWORD
  try {
    & node scripts/staging-rls-provision.mjs seed-hmac-secret
    if ($LASTEXITCODE -ne 0) { throw "Parameterized HMAC secret provisioning failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_PORT, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD -ErrorAction SilentlyContinue
  }
```

### Step 5.4 — Run Initial Platform Seed (`ensurePlatformSeeded`) as `ai_studio_admin`

```powershell
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "ai_studio_admin"
  $env:SQL_PASSWORD = $env:PGPASSWORD
  $env:SAMGROVE_RLS_ENFORCED = "true"
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $env:STAGING_RLS_SECRET

  try {
    @'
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
'@ | & node .\node_modules\tsx\dist\cli.mjs -
    if ($LASTEXITCODE -ne 0) { throw "Initial platform seed failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD, Env:SAMGROVE_RLS_ENFORCED, Env:SAMGROVE_RLS_CONTEXT_SECRET -ErrorAction SilentlyContinue
  }
```

### Step 5.5 — Least-Privilege Runtime Role (`0002`) & Client-Side SCRAM-SHA-256 Verifier Assignment

```powershell
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\0002_least_privilege_runtime_role.sql"

  $env:SQL_HOST = $env:PGHOST
  $env:SQL_PORT = $env:PGPORT
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "ai_studio_admin"
  $env:SQL_PASSWORD = $env:PGPASSWORD
  try {
    & node scripts/staging-rls-provision.mjs set-runtime-scram-password
    if ($LASTEXITCODE -ne 0) { throw "SCRAM-SHA-256 runtime password provisioning failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_PORT, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD -ErrorAction SilentlyContinue
  }
```

---

## 6. Direct Runtime-Role Verification Suite AS `samgrove_app_runtime` (Checks 1–8)

*(Continuing inside the outer `try {` block)*

```powershell
  $env:PGPASSWORD = $env:STAGING_RUNTIME_PASSWORD
```

### Check 1 — Role Identity, Least-Privilege Flags & Zero Broad Built-In Roles

```powershell
  @'
SELECT current_user, session_user, current_database();
SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
FROM pg_roles WHERE rolname = 'samgrove_app_runtime';
SELECT r.rolname AS inherited_role
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.roleid
JOIN pg_roles u ON u.oid = m.member
WHERE u.rolname = 'samgrove_app_runtime';
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U samgrove_app_runtime -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Check 1 failed." }
  # Expected: current_user = samgrove_app_runtime; all 5 flags = false; 0 inherited_role rows
```

### Check 2 — `TEMP` Table Shadowing & `samgrove_security` Internals Blocked (`42501`)

```powershell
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
```

### Check 3 — Direct `set_config('app.*')` GUC Spoofing Blocked

```powershell
  @'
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
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U samgrove_app_runtime -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Check 3 read verification failed." }

  Invoke-NegativePsqlCheck -Description "Forged GUC insert on platform_modules" -SqlInput @'
BEGIN;
SELECT set_config('app.is_platform_owner', 'true', true);
INSERT INTO public.platform_modules (key, name, category, description)
VALUES ('spoof', 'Spoof', 'Core', 'Should fail');
ROLLBACK;
'@
```

### Check 4 — Forged Signature, Expired Timestamp, DB-Truth Failure & Replay Nonce Rejection

```powershell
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

  $env:SQL_HOST = $env:PGHOST
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "samgrove_app_runtime"
  $env:SQL_PASSWORD = $env:STAGING_RUNTIME_PASSWORD
  $env:SAMGROVE_RLS_ENFORCED = "true"
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $env:STAGING_RLS_SECRET

  try {
    @'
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
'@ | & node .\node_modules\tsx\dist\cli.mjs -
    if ($LASTEXITCODE -ne 0) { throw "Check 4c/4d failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD, Env:SAMGROVE_RLS_ENFORCED, Env:SAMGROVE_RLS_CONTEXT_SECRET -ErrorAction SilentlyContinue
  }
```

### Check 5 — Direct Mutations on `users`, `roles`, `permissions`, `role_permissions` Blocked

```powershell
  @(
    "INSERT INTO public.users (uid, email, is_platform_owner) VALUES ('evil-uid', 'evil@example.com', true);",
    "UPDATE public.users SET is_platform_owner = true;",
    "INSERT INTO public.roles (slug, name, scope, description) VALUES ('evil_role', 'Evil', 'platform', 'Should fail');",
    "INSERT INTO public.permissions (key, module_key, description) VALUES ('evil:*', 'company_org', 'Should fail');",
    "INSERT INTO public.role_permissions (role_id, permission_id) VALUES (1, 1);"
  ) | ForEach-Object {
    Invoke-NegativePsqlCheck -SqlInput $_ -Description "Check 5 RBAC/users direct write blocked: $_"
  }
```

### Check 6 — Append-Only Logs & Audit Boundaries Enforced

```powershell
  @'
BEGIN;
UPDATE public.license_history_events SET reason = 'tampered';
DELETE FROM public.license_validation_logs;
DELETE FROM public.audit_logs;
DELETE FROM public.installation_update_logs;
ROLLBACK;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U samgrove_app_runtime -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Check 6 failed." }
  # Expected: UPDATE 0, DELETE 0, DELETE 0, DELETE 0
```

### Check 7 — Persistent End-to-End Application Smoke Test AS `samgrove_app_runtime`

```powershell
  $env:SQL_HOST = $env:PGHOST
  $env:SQL_DB_NAME = "samgrove_rls_staging"
  $env:SQL_USER = "samgrove_app_runtime"
  $env:SQL_PASSWORD = $env:STAGING_RUNTIME_PASSWORD
  $env:SAMGROVE_RLS_ENFORCED = "true"
  $env:SAMGROVE_RLS_CONTEXT_SECRET = $env:STAGING_RLS_SECRET
  $env:PLATFORM_OWNER_EMAIL = "susamim.ss@gmail.com"

  try {
    @'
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
      if (token === 'owner-tok') return { uid: 'stage-owner', email: 'susamim.ss@gmail.com', email_verified: true, name: 'Owner' };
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
'@ | & node .\node_modules\tsx\dist\cli.mjs -
    if ($LASTEXITCODE -ne 0) { throw "Check 7 E2E smoke test failed." }
  } finally {
    Remove-Item Env:SQL_HOST, Env:SQL_DB_NAME, Env:SQL_USER, Env:SQL_PASSWORD, Env:SAMGROVE_RLS_ENFORCED, Env:SAMGROVE_RLS_CONTEXT_SECRET, Env:PLATFORM_OWNER_EMAIL -ErrorAction SilentlyContinue
  }
```

### Check 8 — Pooled Session Cleanup Verification Outside Transaction

```powershell
  @'
SELECT
  samgrove_security.current_mode() AS mode_outside_tx,
  samgrove_security.current_tenant_id() AS tenant_outside_tx,
  (SELECT count(*) FROM public.company_licenses) AS visible_licenses;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U samgrove_app_runtime -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Check 8 failed." }
  # Expected: NULL, NULL, 0
```

---

## 7. Ordered Rollback Rehearsal & Verification

> **Rollback Order Rule:** Always execute `0002_least_privilege_runtime_role_down.sql` **first** so `samgrove_app_runtime` is locked out before RLS policies are disabled by `0001_rls_policies_down.sql`. Both scripts execute through `Invoke-StagingSqlFile` with atomic `current_database() = 'samgrove_rls_staging'` checks.

```powershell
  # Step 7.1 — Revoke runtime role privileges FIRST (0002 Down)
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\rollback\0002_least_privilege_runtime_role_down.sql"

  # Step 7.2 — Verify samgrove_app_runtime lockout BEFORE disabling RLS (must fail 42501)
  $env:PGPASSWORD = $env:STAGING_RUNTIME_PASSWORD
  Invoke-NegativePsqlCheck -Description "Verify samgrove_app_runtime lockout before RLS disable" -SqlInput "SELECT count(*) FROM public.tenants;"

  # Step 7.3 — Roll back RLS policies (0001 Down) & verify clean removal
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure
  Invoke-StagingSqlFile -SqlRelativePath "drizzle\rollback\0001_rls_policies_down.sql"

  @'
SELECT
  (SELECT count(*) FILTER (WHERE rowsecurity) FROM pg_tables WHERE schemaname = 'public') AS rls_enabled_tables,
  (SELECT count(*) FROM pg_policies WHERE schemaname = 'public') AS remaining_policies,
  (SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = 'PUBLIC' AND table_schema = 'public') AS public_schema_grants,
  EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'samgrove_security') AS has_security_schema;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d samgrove_rls_staging -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Rollback verification query failed." }
  # Expected: rls_enabled_tables = 0, remaining_policies = 0, public_schema_grants = 0, has_security_schema = false

  $rehearsalSucceeded = $true
```

---

## 8. Success-Only Disposable Cleanup & Outer `finally` Global Sanitization

Only drop `samgrove_rls_staging` when `$rehearsalSucceeded` is `$true` and strictly against `postgres` + loopback. If an exception occurred in Sections 2–7, execution jumps straight to `finally`, preserving `samgrove_rls_staging` for inspection while guaranteeing full cleanup of secrets, `SecureString`, tracked proxy PID, temp files, and history:

```powershell
  # Runs ONLY if Sections 2-7 completed without error
  Assert-LoopbackTarget
  Set-PgPasswordFromSecureString -SecureValue $AdminSecure
  @'
DO $$
BEGIN
  IF current_database() <> 'postgres' THEN
    RAISE EXCEPTION 'ABORT: DROP DATABASE must run from postgres control DB, got %', current_database();
  END IF;
END $$;
DROP DATABASE IF EXISTS samgrove_rls_staging;
'@ | & psql -X -h $env:PGHOST -p $env:PGPORT -U ai_studio_admin -d postgres -v ON_ERROR_STOP=1
  if ($LASTEXITCODE -ne 0) { throw "Failed dropping disposable samgrove_rls_staging." }
} finally {
  if (-not $rehearsalSucceeded) {
    Write-Warning "Rehearsal stopped before completion. 'samgrove_rls_staging' was NOT auto-dropped so diagnostic state is preserved."
    if ($proxyErrLog -and (Test-Path $proxyErrLog)) {
      $proxyTail = Get-Content -Path $proxyErrLog -Tail 20 -ErrorAction SilentlyContinue
      if ($proxyTail) {
        Write-Host "=== Cloud SQL Auth Proxy diagnostic stderr (last 20 lines) ===" -ForegroundColor Yellow
        $proxyTail | ForEach-Object { Write-Host $_ }
      }
    }
  }

  # 1. Clear all sensitive and rehearsal environment variables
  $envVarsToClear = @(
    "PGPASSWORD", "PGHOST", "PGPORT",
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

  # 2. Dispose SecureString and remove sensitive variables
  try {
    if ($AdminSecure) {
      $AdminSecure.Dispose()
      $AdminSecure = $null
    }
  } catch {
    $cleanupFailures.Add("Failed disposing SecureString `$AdminSecure: $($_.Exception.Message)")
  }

  # 3. Stop ONLY the cloud-sql-proxy process started by this runbook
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

  # 4. Delete ONLY temporary files created by this runbook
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

  # 5. Clear PowerShell command history
  try {
    Clear-History -ErrorAction Stop
  } catch {
    $cleanupFailures.Add("Failed clearing PowerShell history: $($_.Exception.Message)")
  }

  # 6. Explicitly surface any cleanup errors without masking an earlier try exception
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

# Verify repository has zero untracked secret files
git status --short
```

---

## 9. Staging-Only vs. Production Boundaries

| Step / Artifact | **Staging Rehearsal (`samgrove_rls_staging`)** | **Production / Live Cloud Run Cutover** |
| :--- | :--- | :--- |
| **Database Target** | Newly created disposable `samgrove_rls_staging` on an isolated non-prod instance (`DROP`/`CREATE DATABASE` restricted to `samgrove_rls_staging`). | Live Cloud SQL database after an on-demand backup (**NEVER** run `DROP DATABASE` or destructive DDL). |
| **Migrations Applied** | `0000` -> `0001` -> parameterized `$1` HMAC secret -> `ensurePlatformSeeded()` -> `0002` -> client-side SCRAM-SHA-256 verifier. | Verify baseline schema drift first; apply `0001` -> Secret Manager HMAC sync -> `0002` -> Secret Manager SCRAM/password sync as `ai_studio_admin`. |
| **HMAC & Runtime Secrets** | Ephemeral hex values generated in PowerShell memory via Node `crypto`, destroyed in outer `finally`, never reused. | Provisioned in **Google Secret Manager** (`SAMGROVE_RLS_CONTEXT_SECRET`, `samgrove_app_runtime` password) with strict IAM least privilege and rotation. |
| **Authentication in Tests** | Mock `verifyIdToken` inside the local `Check 7` Express smoke harness only. | Real Firebase Admin `verifyIdToken` with `email_verified === true` and `PLATFORM_OWNER_EMAIL` configured. |
| **Runtime Enforcement Flag** | Scoped strictly to Check 4 / Check 7 PowerShell blocks, immediately cleared in `finally`. | Set `SQL_USER=samgrove_app_runtime` + `SAMGROVE_RLS_ENFORCED=true` via staged Cloud Run revision **only after** `0001`–`0002` + secret seeding complete. |
| **Rollback Scope** | Rehearsal always runs `0002_down` -> lockout verification -> `0001_down` inside `samgrove_rls_staging`, and drops `samgrove_rls_staging` only on success. | **NEVER** drops the production database; drains Cloud Run traffic first, runs `0002_down` -> lockout verify -> `0001_down`, and deploys a revision with `SAMGROVE_RLS_ENFORCED` unset. |
| **Staging-to-Cutover Separation** | Rehearsal uses ephemeral staging secrets, mock `verifyIdToken` in Check 7 only, and never alters live dev/prod databases or Cloud Run revisions. | **Verified Scope vs. Untested Gates:** Offline TypeScript/Node tests pass in build environment; native Windows PowerShell 5.1 (`Verify-StagingRlsReadiness.ps1`), read-only GCP/PG preflight (`Test-StagingRlsPreflight.ps1`), and live staging rehearsal (`Invoke-StagingRlsRehearsal.ps1`) require execution on the operator's authorized Windows workstation. |
