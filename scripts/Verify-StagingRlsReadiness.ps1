<#
.SYNOPSIS
  SAMGROVE Single Windows PowerShell 5.1 Readiness & Parser Verification Entry Point.

.DESCRIPTION
  Runs strictly offline, non-destructive verification checks on a Windows workstation
  before running Test-StagingRlsPreflight.ps1:
    1. Confirms execution under native Windows PowerShell 5.1.
    2. Verifies repository root and required RLS staging / rollback / doc files.
    3. Verifies pure 7-bit ASCII (no UTF-8/UTF-16 BOM) and native PowerShell 5.1
       AST parsing on every .ps1 script in scripts\.
    4. Checks static PS 5.1 compatibility and read-only SQL invariants on preflight.
    5. Extracts the actual Test-StagingRlsEnvEntries and Test-StagingRlsDotEnvLines
       functions from scripts\Test-StagingRlsPreflight.ps1 AST in memory (without
       executing preflight or reading real .env* files) and runs an isolated synthetic
       test suite covering null/absent/empty/whitespace/malformed/duplicate/credential
       and secret-redaction guarantees.
    6. Confirms live $env:SAMGROVE_RLS_ENFORCED is currently unset or disabled.
    7. Runs offline Node syntax check, offline TypeScript lint (tsc --noEmit), and
       offline unit tests without connecting to PostgreSQL or GCP.

  Returns exit code 0 only if all automated readiness gates pass; otherwise exits nonzero.
  Does not modify environment variables, repository files, or database/cloud state.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Verify-StagingRlsReadiness.ps1
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$script:Failures = New-Object System.Collections.Generic.List[string]
$script:ChecksRun = 0

function Add-PassResult {
  param([Parameter(Mandatory = $true)][string]$Message)
  $script:ChecksRun++
  Write-Host ("  [PASS] {0}" -f $Message) -ForegroundColor Green
}

function Add-FailResult {
  param([Parameter(Mandatory = $true)][string]$Message)
  $script:ChecksRun++
  $script:Failures.Add($Message)
  Write-Host ("  [FAIL] {0}" -f $Message) -ForegroundColor Red
}

function Invoke-NativeSafe {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @()
  )
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $rawOut = @(& $FilePath @ArgumentList 2>&1)
    $exitCode = $LASTEXITCODE
    return @{
      ExitCode = $exitCode
      Output   = @($rawOut | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
    }
  } finally {
    $ErrorActionPreference = $prevEap
  }
}

Write-Host "`n=== SAMGROVE RLS Staging Readiness Verification (Windows PowerShell 5.1) ===" -ForegroundColor Cyan

# -----------------------------------------------------------------------------
# 1. Native Windows PowerShell 5.1 Check
# -----------------------------------------------------------------------------
Write-Host "`n[1/7] Checking PowerShell runtime version..." -ForegroundColor Cyan
$psVer = $PSVersionTable.PSVersion
$detectedEdition = if ($PSVersionTable.ContainsKey("PSEdition")) { [string]$PSVersionTable["PSEdition"] } else { "Unknown" }
if ($psVer.Major -eq 5 -and $psVer.Minor -eq 1 -and $detectedEdition -eq "Desktop") {
  Add-PassResult "Running on native Windows PowerShell $($psVer.ToString()) ($detectedEdition)."
} else {
  Add-FailResult "Expected Windows PowerShell 5.1 (Desktop), got $($psVer.ToString()) ($detectedEdition)."
}

# -----------------------------------------------------------------------------
# 2. Repository Root & Required Files Check
# -----------------------------------------------------------------------------
Write-Host "`n[2/7] Checking repository root and required workflow files..." -ForegroundColor Cyan
$requiredFiles = @(
  "package.json",
  "drizzle\0000_baseline_schema.sql",
  "drizzle\0001_rls_policies.sql",
  "drizzle\0002_least_privilege_runtime_role.sql",
  "drizzle\rollback\0001_rls_policies_down.sql",
  "drizzle\rollback\0002_least_privilege_runtime_role_down.sql",
  "scripts\StagingRls.Common.ps1",
  "scripts\Test-StagingRlsPreflight.ps1",
  "scripts\Invoke-StagingRlsRehearsal.ps1",
  "scripts\staging-rls-provision.mjs",
  "scripts\Verify-StagingRlsReadiness.ps1",
  "src\domain\stagingPreflightLogic.test.ts",
  "docs\WINDOWS_STAGING_RLS_EXECUTION.md",
  "docs\STAGING_RLS_REHEARSAL.md"
)
$missingFiles = @($requiredFiles | Where-Object { -not (Test-Path -LiteralPath $_) })
if ($missingFiles.Count -eq 0) {
  Add-PassResult "All $($requiredFiles.Count) required repository files are present."
} else {
  Add-FailResult ("Missing required files (run from repository root): " + ($missingFiles -join ", "))
}

# -----------------------------------------------------------------------------
# 3. Byte-Level Pure ASCII / BOM & Native PS 5.1 AST Parsing on All .ps1 Scripts
# -----------------------------------------------------------------------------
Write-Host "`n[3/7] Checking encoding (pure 7-bit ASCII, no BOM) and PS 5.1 AST parse..." -ForegroundColor Cyan
$ps1Files = @(Get-ChildItem -Path "scripts" -Filter "*.ps1" -File | Sort-Object Name)
$preflightAst = $null

if ($ps1Files.Count -lt 3) {
  Add-FailResult "Expected at least 3 .ps1 files in scripts\, found $($ps1Files.Count)."
}

foreach ($ps1 in $ps1Files) {
  $bytes = [System.IO.File]::ReadAllBytes($ps1.FullName)
  $hasBom = (
    ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) -or
    ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF)))
  )
  $nonAsciiCount = 0
  for ($bIdx = 0; $bIdx -lt $bytes.Length; $bIdx++) {
    if ($bytes[$bIdx] -gt 0x7F) { $nonAsciiCount++ }
  }

  if ($hasBom -or $nonAsciiCount -gt 0) {
    Add-FailResult "$($ps1.Name): Encoding violation (hasBom=$hasBom, nonAsciiBytes=$nonAsciiCount)."
  } else {
    Add-PassResult "$($ps1.Name): Pure 7-bit ASCII without BOM ($($bytes.Length) bytes)."
  }

  $parseTokens = $null
  $parseErrors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($ps1.FullName, [ref]$parseTokens, [ref]$parseErrors)
  if ($parseErrors -and @($parseErrors).Count -gt 0) {
    $errDetails = ($parseErrors | ForEach-Object { "L$($_.Extent.StartLineNumber):C$($_.Extent.StartColumnNumber) $($_.Message)" }) -join " | "
    Add-FailResult "$($ps1.Name): AST parse failed -> $errDetails"
  } else {
    Add-PassResult "$($ps1.Name): Native PowerShell AST parsed with 0 errors."
    if ($ps1.Name -eq "Test-StagingRlsPreflight.ps1") {
      $preflightAst = $ast
    }
  }

  $ps7AstHits = @($ast.FindAll({
    param($node)
    if ($node -is [System.Management.Automation.Language.VariableExpressionAst]) {
      return ($node.VariablePath.UserPath -imatch '^(?:global:|script:|local:|private:)?PSStyle$')
    }
    if ($node -is [System.Management.Automation.Language.CommandParameterAst]) {
      return ($node.ParameterName -ieq 'AsHashtable')
    }
    return ("$($node.GetType().Name)" -in @('TernaryExpressionAst', 'PipelineChainAst'))
  }, $true))
  $ps7Tokens = @($parseTokens | Where-Object { "$($_.Kind)" -in @("QuestionQuestion", "QuestionQuestionEquals", "AmpersandAmpersand", "PipePipe") })
  if ($ps7AstHits.Count -gt 0 -or $ps7Tokens.Count -gt 0) {
    Add-FailResult "$($ps1.Name): Contains PowerShell 7+ only construct (executable `$PSStyle, -AsHashtable, or PS7 operator/AST node)."
  } else {
    Add-PassResult "$($ps1.Name): No unsupported PowerShell 7+ constructs detected."
  }
}

# -----------------------------------------------------------------------------
# 4. Static Read-Only & Safety Invariants on Preflight Script
# -----------------------------------------------------------------------------
Write-Host "`n[4/7] Verifying static read-only invariants on Test-StagingRlsPreflight.ps1..." -ForegroundColor Cyan
if (Test-Path -LiteralPath "scripts\Test-StagingRlsPreflight.ps1") {
  $pfSrc = [System.IO.File]::ReadAllText((Resolve-Path "scripts\Test-StagingRlsPreflight.ps1").Path)
  $sqlMatches = [regex]::Matches($pfSrc, '\$sql[A-Za-z0-9_]*\s*=\s*@''([\s\S]*?)''@')
  $mutatingSqlBlocks = @()
  foreach ($m in $sqlMatches) {
    $sqlBlock = $m.Groups[1].Value
    if ($sqlBlock -match '(?i)\b(CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|TRUNCATE|GRANT|REVOKE)\b') {
      $mutatingSqlBlocks += $sqlBlock
    }
  }
  if ($sqlMatches.Count -lt 5) {
    Add-FailResult "Expected >= 5 read-only SQL query blocks in Test-StagingRlsPreflight.ps1, found $($sqlMatches.Count)."
  } elseif ($mutatingSqlBlocks.Count -gt 0) {
    Add-FailResult "Test-StagingRlsPreflight.ps1 contains mutating SQL statements inside SQL query blocks."
  } else {
    Add-PassResult "Test-StagingRlsPreflight.ps1 SQL query blocks ($($sqlMatches.Count)) contain no mutating SQL/DDL statements."
  }

  if ($pfSrc -match 'originalEnvState' -and $pfSrc -match 'Clear-History' -and $pfSrc -match 'Stop-Process') {
    Add-PassResult "Test-StagingRlsPreflight.ps1 includes env restore, proxy PID stop, and history clear lifecycle."
  } else {
    Add-FailResult "Test-StagingRlsPreflight.ps1 is missing expected cleanup lifecycle controls."
  }
}

# -----------------------------------------------------------------------------
# 5. Execute Isolated Synthetic Tests on ACTUAL Preflight AST Functions
# -----------------------------------------------------------------------------
Write-Host "`n[5/7] Executing isolated synthetic tests against actual preflight parser & env functions..." -ForegroundColor Cyan
if ($null -eq $preflightAst) {
  Add-FailResult "Cannot execute AST function tests because Test-StagingRlsPreflight.ps1 AST was unavailable."
} else {
  $fnAsts = @($preflightAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    ($node.Name -in @("Test-StagingRlsEnvEntries", "Test-StagingRlsDotEnvLines"))
  }, $true))

  $envFnAst = $fnAsts | Where-Object { $_.Name -eq "Test-StagingRlsEnvEntries" } | Select-Object -First 1
  $dotEnvFnAst = $fnAsts | Where-Object { $_.Name -eq "Test-StagingRlsDotEnvLines" } | Select-Object -First 1

  if ($null -eq $envFnAst -or $null -eq $dotEnvFnAst) {
    Add-FailResult "Failed locating Test-StagingRlsEnvEntries or Test-StagingRlsDotEnvLines in Test-StagingRlsPreflight.ps1."
  } else {
    # Compile and invoke inside an isolated scriptblock so caller scope stays clean
    $isolatedRunner = {
      param([string]$EnvFnSrc, [string]$DotEnvFnSrc)
      Set-StrictMode -Version Latest
      $ErrorActionPreference = "Stop"

      . ([scriptblock]::Create($EnvFnSrc))
      . ([scriptblock]::Create($DotEnvFnSrc))

      $assertions = New-Object System.Collections.Generic.List[string]
      $synthSecrets = @(
        'SYNTH_SECRET_ALPHA_98765',
        'SYNTH_PASS_BETA_54321',
        'postgres://synthuser:synthpass@127.0.0.1:5432/fakedb',
        'my#secret#inside#quotes',
        'va\"lue#secret',
        'C:\\synth\\path\\secret_key'
      )

      function Assert-EnvCase {
        param([string]$Label, [object[]]$Entries, [int]$ExpectedBlockers, [int]$ExpectedManuals = -1)
        $res = Test-StagingRlsEnvEntries -EnvEntries $Entries
        $bCount = @($res.Blockers).Count
        $mCount = @($res.ManualChecks).Count
        if ($bCount -ne $ExpectedBlockers) {
          throw "ENV case '$Label' failed: expected $ExpectedBlockers blocker(s), got $bCount -> $($res.Blockers -join '; ')"
        }
        if ($ExpectedManuals -ge 0 -and $mCount -ne $ExpectedManuals) {
          throw "ENV case '$Label' failed: expected $ExpectedManuals manual check(s), got $mCount"
        }
        foreach ($msg in (@($res.Blockers) + @($res.ManualChecks))) {
          foreach ($sec in $synthSecrets) {
            if ($msg.Contains($sec)) {
              throw "REDACTION FAILURE in ENV case '$Label': secret literal leaked in message."
            }
          }
        }
        $assertions.Add($Label)
      }

      function Assert-DotEnvCase {
        param([string]$Label, [string[]]$Lines, [int]$ExpectedBlockers, [int]$ExpectedManuals = -1)
        $res = Test-StagingRlsDotEnvLines -FileName ".env.synthetic" -Lines $Lines
        $bCount = @($res.Blockers).Count
        $mCount = @($res.ManualChecks).Count
        if ($bCount -ne $ExpectedBlockers) {
          throw "DOTENV case '$Label' failed: expected $ExpectedBlockers blocker(s), got $bCount -> $($res.Blockers -join '; ')"
        }
        if ($ExpectedManuals -ge 0 -and $mCount -ne $ExpectedManuals) {
          throw "DOTENV case '$Label' failed: expected $ExpectedManuals manual check(s), got $mCount"
        }
        foreach ($msg in (@($res.Blockers) + @($res.ManualChecks))) {
          foreach ($sec in $synthSecrets) {
            if ($msg.Contains($sec)) {
              throw "REDACTION FAILURE in DOTENV case '$Label': secret literal leaked in message."
            }
          }
        }
        $assertions.Add($Label)
      }

      # --- Live Env Cases (StrictMode + null + absent + empty + whitespace + case + credentials) ---
      Assert-EnvCase "absent SAMGROVE_RLS_ENFORCED" @(@{ Name = "APP_API_KEY"; Value = "SYNTH_SECRET_ALPHA_98765" }) 0 0
      Assert-EnvCase "null SAMGROVE_RLS_ENFORCED under StrictMode" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = $null }) 0 0
      Assert-EnvCase "empty SAMGROVE_RLS_ENFORCED" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = "" }) 0 0
      Assert-EnvCase "whitespace-only spaces SAMGROVE_RLS_ENFORCED" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = "   " }) 1 0
      Assert-EnvCase "whitespace-only tab SAMGROVE_RLS_ENFORCED" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = "`t" }) 1 0

      foreach ($disabledVal in @("false", "FALSE", "0", "no", "NO", "off", "OFF", " false ")) {
        Assert-EnvCase "disabled env '$disabledVal'" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = $disabledVal }) 0 0
      }
      foreach ($enabledVal in @("true", "TRUE", "1", "yes", "YES", " true ", "`t1`n")) {
        Assert-EnvCase "enabled env '$enabledVal'" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = $enabledVal }) 1 0
      }
      foreach ($ambigVal in @("maybe", "2", "on", "enabled", "trueish", "false # comment", "invalid")) {
        Assert-EnvCase "ambiguous env '$ambigVal'" @(@{ Name = "SAMGROVE_RLS_ENFORCED"; Value = $ambigVal }) 1 0
      }

      Assert-EnvCase "duplicate conflicting Env entries" @(
        @{ Name = "SAMGROVE_RLS_ENFORCED"; Value = "false" },
        @{ Name = "SAMGROVE_RLS_ENFORCED"; Value = "true" }
      ) 1 0

      foreach ($credVar in @(
        "SQL_CUSTOM_TOKEN", "sql_signing_secret", "SQL_REPLICA_KEY",
        "SQL_BACKUP_URI", "SQL_RO_URL", "SQL_AUTH_PASSWORD",
        "PGPASSWORD", "DATABASE_URL", "SAMGROVE_LICENSE_PRIVATE_KEY",
        "FIREBASE_PRIVATE_KEY", "SAMGROVE_RLS_CONTEXT_SECRET",
        "STAGING_RLS_SECRET", "STAGING_RUNTIME_PASSWORD"
      )) {
        Assert-EnvCase "env credential $credVar redacted" @(@{ Name = $credVar; Value = "SYNTH_SECRET_ALPHA_98765" }) 1 0
      }
      Assert-EnvCase "unrelated APP_API_KEY allowed" @(@{ Name = "APP_API_KEY"; Value = "SYNTH_SECRET_ALPHA_98765" }) 0 0

      # --- .env* Parser Cases ---
      Assert-DotEnvCase "empty and comment-only lines" @("", "   ", "# comment only", "SAMGROVE_RLS_ENFORCED=", "SAMGROVE_RLS_ENFORCED=#c") 0 0
      Assert-DotEnvCase "disabled variants in .env" @(
        'SAMGROVE_RLS_ENFORCED=false',
        'export SAMGROVE_RLS_ENFORCED=FALSE',
        'SAMGROVE_RLS_ENFORCED="0"',
        "SAMGROVE_RLS_ENFORCED='no'",
        'SAMGROVE_RLS_ENFORCED=off # disabled safely'
      ) 0 0
      Assert-DotEnvCase "enabled true with inline comment" @('SAMGROVE_RLS_ENFORCED=true # comment') 1 0
      Assert-DotEnvCase "enabled yes quoted with inline comment" @('SAMGROVE_RLS_ENFORCED="yes" # enable') 1 0
      Assert-DotEnvCase "unquoted hash without space fails closed" @('SAMGROVE_RLS_ENFORCED=true#comment') 1 0
      Assert-DotEnvCase "malformed quote trailing text fails closed" @('SAMGROVE_RLS_ENFORCED="false" unexpected') 1 0
      Assert-DotEnvCase "unclosed quote fails closed" @('SAMGROVE_RLS_ENFORCED="false') 1 0
      Assert-DotEnvCase "single quote apostrophe fails closed" @("SAMGROVE_RLS_ENFORCED='can't'") 1 0
      Assert-DotEnvCase "escaped double quotes and backslashes" @(
        'SQL_CUSTOM_TOKEN="va\"lue#secret"',
        'SQL_BACKUP_URI="C:\\synth\\path\\secret_key"',
        'SQL_PASSWORD="my#secret#inside#quotes"'
      ) 3 0
      Assert-DotEnvCase "duplicate conflicting SAMGROVE_RLS_ENFORCED true then false" @(
        'SAMGROVE_RLS_ENFORCED=true',
        'SAMGROVE_RLS_ENFORCED=false'
      ) 1 0
      Assert-DotEnvCase "duplicate conflicting SAMGROVE_RLS_ENFORCED false then true" @(
        'SAMGROVE_RLS_ENFORCED=false',
        'SAMGROVE_RLS_ENFORCED=true'
      ) 1 0
      Assert-DotEnvCase "unrecognized export value fails closed" @('export SAMGROVE_RLS_ENFORCED=enabled') 1 0
      Assert-DotEnvCase "generic case-insensitive SQL credentials blocked & redacted" @(
        'sql_custom_token=SYNTH_SECRET_ALPHA_98765',
        "SQL_SIGNING_SECRET='SYNTH_PASS_BETA_54321'",
        'DATABASE_URL=postgres://synthuser:synthpass@127.0.0.1:5432/fakedb',
        'APP_API_KEY=SYNTH_SECRET_ALPHA_98765'
      ) 3 0

      $multiResA1 = Test-StagingRlsDotEnvLines -FileName ".env" -Lines @('SAMGROVE_RLS_ENFORCED=true')
      $multiResA2 = Test-StagingRlsDotEnvLines -FileName ".env.local" -Lines @('SAMGROVE_RLS_ENFORCED=false')
      $multiA = @($multiResA1.Blockers) + @($multiResA2.Blockers)

      $multiResB1 = Test-StagingRlsDotEnvLines -FileName ".env" -Lines @('SAMGROVE_RLS_ENFORCED=false')
      $multiResB2 = Test-StagingRlsDotEnvLines -FileName ".env.local" -Lines @('SAMGROVE_RLS_ENFORCED=true')
      $multiB = @($multiResB1.Blockers) + @($multiResB2.Blockers)

      if ($multiA.Count -ne 1 -or $multiB.Count -ne 1) {
        throw "Multi-file duplicate SAMGROVE_RLS_ENFORCED check failed: expected 1 blocker in each order, got $($multiA.Count) and $($multiB.Count)."
      }
      $assertions.Add("multi-file duplicate SAMGROVE_RLS_ENFORCED")

      return $assertions.Count
    }

    try {
      $passedAssertions = & $isolatedRunner $envFnAst.Extent.Text $dotEnvFnAst.Extent.Text
      Add-PassResult "Executed $passedAssertions isolated PowerShell 5.1 parser/env/redaction test groups successfully."
    } catch {
      Add-FailResult ("Isolated AST parser/env test failed: " + $_.Exception.Message)
    }
  }
}

# -----------------------------------------------------------------------------
# 6. Live Process SAMGROVE_RLS_ENFORCED Guard (Non-Mutating)
# -----------------------------------------------------------------------------
Write-Host "`n[6/7] Checking live process SAMGROVE_RLS_ENFORCED state (read-only)..." -ForegroundColor Cyan
$rlsEnvVal = [Environment]::GetEnvironmentVariable("SAMGROVE_RLS_ENFORCED", "Process")
if ([string]::IsNullOrEmpty($rlsEnvVal)) {
  Add-PassResult "Process SAMGROVE_RLS_ENFORCED is unset/empty."
} elseif (-not [string]::IsNullOrWhiteSpace($rlsEnvVal) -and ($rlsEnvVal.Trim().ToLowerInvariant() -in @("false", "0", "no", "off"))) {
  Add-PassResult "Process SAMGROVE_RLS_ENFORCED is explicitly disabled."
} else {
  Add-FailResult "Process SAMGROVE_RLS_ENFORCED is enabled or ambiguous (value redacted); unset before preflight."
}

# -----------------------------------------------------------------------------
# 7. Offline Node / TypeScript Verification (Zero PostgreSQL / Cloud Calls)
# -----------------------------------------------------------------------------
Write-Host "`n[7/7] Running offline Node syntax, TypeScript lint, and offline unit tests..." -ForegroundColor Cyan
foreach ($reqTool in @("node")) {
  if (-not (Get-Command $reqTool -ErrorAction SilentlyContinue)) {
    Add-FailResult "Required tool '$reqTool' is not on PATH."
  }
}

$tsxCli = "node_modules\tsx\dist\cli.mjs"
$tscCli = "node_modules\typescript\bin\tsc"
$hasLocalTsx = (Test-Path -LiteralPath "node_modules\tsx\package.json") -and (Test-Path -LiteralPath $tsxCli -PathType Leaf)
$hasLocalTsc = (Test-Path -LiteralPath "node_modules\typescript\package.json") -and (Test-Path -LiteralPath $tscCli -PathType Leaf)
$installHint = if (Test-Path -LiteralPath "bun.lock") {
  "Install local dependencies first with 'bun install --frozen-lockfile' (this repo uses bun.lock) or 'npm install' (including devDependencies; npm ci requires a package-lock.json)."
} else {
  "Install local dependencies first with 'npm install' (including devDependencies)."
}

if (Get-Command node -ErrorAction SilentlyContinue) {
  $mjsCheck = Invoke-NativeSafe -FilePath "node" -ArgumentList @("--check", "scripts\staging-rls-provision.mjs")
  if ($mjsCheck.ExitCode -eq 0) {
    Add-PassResult "node --check scripts\staging-rls-provision.mjs succeeded."
  } else {
    Add-FailResult ("node --check failed: " + ($mjsCheck.Output -join " | "))
  }
}

if (-not $hasLocalTsx) {
  Add-FailResult "Missing local dependency 'tsx' (package.json requires tsx ^4.23.15); offline unit tests could not run. $installHint"
} elseif (Get-Command node -ErrorAction SilentlyContinue) {
  $offlineTests = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxCli, "--test", "src\domain\stagingPreflightLogic.test.ts", "src\domain\domainLogic.test.ts")
  if ($offlineTests.ExitCode -eq 0) {
    Add-PassResult "Offline unit tests (stagingPreflightLogic + domainLogic) passed."
  } else {
    Add-FailResult ("Offline unit tests failed: " + (($offlineTests.Output | Select-Object -Last 10) -join " | "))
  }
}

if (-not $hasLocalTsc) {
  Add-FailResult "Missing local devDependency 'typescript' (provides 'tsc' for npm run lint; package.json requires typescript ^7.0.2). $installHint"
} elseif (Get-Command node -ErrorAction SilentlyContinue) {
  $lintRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tscCli, "--noEmit")
  if ($lintRes.ExitCode -eq 0) {
    Add-PassResult "Direct TypeScript compiler (tsc --noEmit) passed."
  } else {
    Add-FailResult ("Direct TypeScript compiler failed: " + (($lintRes.Output | Select-Object -Last 10) -join " | "))
  }
}

# -----------------------------------------------------------------------------
# Summary
# -----------------------------------------------------------------------------
Write-Host "`n=============================================================================" -ForegroundColor Cyan
Write-Host ("READINESS SUMMARY: {0} check(s) evaluated, {1} failure(s)." -f $script:ChecksRun, $script:Failures.Count) -ForegroundColor Cyan
Write-Host "=============================================================================" -ForegroundColor Cyan
if ($script:Failures.Count -gt 0) {
  $script:Failures | ForEach-Object { Write-Host "  [FAIL] $_" -ForegroundColor Red }
  exit 1
}
Write-Host "READINESS_VERIFICATION_PASS: Proceed only with explicit authorization to Test-StagingRlsPreflight.ps1." -ForegroundColor Green
exit 0
