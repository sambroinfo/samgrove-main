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
    4. Checks static PS 5.1 compatibility, complexity, ADC token discard, and read-only
       SQL/cleanup invariants across preflight, rehearsal, and shared common helpers.
    5. Extracts the actual parser/env functions from scripts\Test-StagingRlsPreflight.ps1
       and Invoke-NativeSafe helpers from scripts\StagingRls.Common.ps1 in memory
       (without executing preflight or reading real .env* files) and runs isolated
       synthetic tests covering all 56 parser/env/redaction cases plus all
       Invoke-NativeSafe behavior combinations.
    6. Confirms live $env:SAMGROVE_RLS_ENFORCED is currently unset or disabled.
    7. Dot-sources StagingRls.Common.ps1 and runs offline Node syntax check, direct
       Node dependency resolution + unit tests (via tsx dist/cli.mjs), TypeScript
       check (tsc --noEmit), and no-.bin-shim self-tests without PostgreSQL or GCP.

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

$commonHelperPath = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { Join-Path $PSScriptRoot "StagingRls.Common.ps1" } else { Join-Path (Get-Location).Path "scripts\StagingRls.Common.ps1" }

function Test-SemverCaretSatisfied {
  param(
    [Parameter(Mandatory = $true)][string]$InstalledVersion,
    [Parameter(Mandatory = $true)][string]$DeclaredRange
  )
  $instMatch = [regex]::Match($InstalledVersion.Trim(), '^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$')
  if (-not $instMatch.Success) { return $false }
  $instMajor = [int]$instMatch.Groups[1].Value
  $instMinor = [int]$instMatch.Groups[2].Value
  $instPatch = [int]$instMatch.Groups[3].Value

  $rangeMatch = [regex]::Match($DeclaredRange.Trim(), '^([\^~]?)\s*(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$')
  if (-not $rangeMatch.Success) { return $false }
  $op = $rangeMatch.Groups[1].Value
  $reqMajor = [int]$rangeMatch.Groups[2].Value
  $reqMinor = [int]$rangeMatch.Groups[3].Value
  $reqPatch = [int]$rangeMatch.Groups[4].Value

  $instVer = [version]::new($instMajor, $instMinor, $instPatch)
  $lowerVer = [version]::new($reqMajor, $reqMinor, $reqPatch)
  if ($instVer -lt $lowerVer) { return $false }

  if ($op -eq "") {
    $upperVer = [version]::new($reqMajor, $reqMinor, $reqPatch + 1)
  } elseif ($op -eq "~") {
    $upperVer = [version]::new($reqMajor, $reqMinor + 1, 0)
  } elseif ($reqMajor -gt 0) {
    $upperVer = [version]::new($reqMajor + 1, 0, 0)
  } elseif ($reqMinor -gt 0) {
    $upperVer = [version]::new(0, $reqMinor + 1, 0)
  } else {
    $upperVer = [version]::new(0, 0, $reqPatch + 1)
  }
  return ($instVer -lt $upperVer)
}

function Resolve-LocalNodePackage {
  param(
    [Parameter(Mandatory = $true)][string]$RootDir,
    [Parameter(Mandatory = $true)][string]$PackageName,
    [Parameter(Mandatory = $true)][string]$EntrypointRelativePath,
    [Parameter(Mandatory = $true)][string]$DeclaredRange
  )
  $manifestRelPath = "node_modules\$PackageName\package.json"
  $manifestPath = Join-Path $RootDir $manifestRelPath
  $entryPath = Join-Path $RootDir $EntrypointRelativePath

  if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    return [pscustomobject]@{
      Valid          = $false
      Version        = $null
      EntrypointPath = $null
      Reason         = "Manifest not found: $manifestRelPath"
    }
  }

  $manifest = $null
  try {
    $rawJson = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($rawJson)) {
      throw "Empty manifest JSON."
    }
    $manifest = $rawJson | ConvertFrom-Json -ErrorAction Stop
  } catch {
    return [pscustomobject]@{
      Valid          = $false
      Version        = $null
      EntrypointPath = $null
      Reason         = "Malformed package manifest '$manifestRelPath': $($_.Exception.Message)"
    }
  }

  $pkgName = [string](Get-JsonProp -Object $manifest -Name "name")
  $pkgVersion = [string](Get-JsonProp -Object $manifest -Name "version")
  if ($pkgName -ne $PackageName -or [string]::IsNullOrWhiteSpace($pkgVersion)) {
    return [pscustomobject]@{
      Valid          = $false
      Version        = $pkgVersion
      EntrypointPath = $null
      Reason         = "Invalid name/version in '$manifestRelPath' (name='$pkgName', version='$pkgVersion')."
    }
  }

  if (-not (Test-SemverCaretSatisfied -InstalledVersion $pkgVersion -DeclaredRange $DeclaredRange)) {
    return [pscustomobject]@{
      Valid          = $false
      Version        = $pkgVersion
      EntrypointPath = $null
      Reason         = "Installed '$PackageName@$pkgVersion' does not satisfy declared range '$DeclaredRange'."
    }
  }

  if (-not (Test-Path -LiteralPath $entryPath -PathType Leaf)) {
    return [pscustomobject]@{
      Valid          = $false
      Version        = $pkgVersion
      EntrypointPath = $null
      Reason         = "Executable entrypoint missing: $EntrypointRelativePath (manifest alone is insufficient)."
    }
  }

  return [pscustomobject]@{
    Valid          = $true
    Version        = $pkgVersion
    EntrypointPath = $entryPath
    Reason         = "Resolved $PackageName@$pkgVersion -> $EntrypointRelativePath"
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
  "drizzle\rls_for_remaining_tables.sql",
  "drizzle\rls_policy_context_reconciliation.sql",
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
$commonAst = $null

if ($ps1Files.Count -lt 4) {
  Add-FailResult "Expected at least 4 .ps1 files in scripts\, found $($ps1Files.Count)."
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
    } elseif ($ps1.Name -eq "StagingRls.Common.ps1") {
      $commonAst = $ast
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
# 4. Static Read-Only, Safety, ADC-Discard & Complexity Invariants
# -----------------------------------------------------------------------------
Write-Host "`n[4/7] Verifying static read-only, shared-helper, ADC-discard, and complexity invariants..." -ForegroundColor Cyan
if ((Test-Path -LiteralPath "scripts\Test-StagingRlsPreflight.ps1") -and (Test-Path -LiteralPath "scripts\StagingRls.Common.ps1") -and (Test-Path -LiteralPath "scripts\Invoke-StagingRlsRehearsal.ps1")) {
  $pfSrc = [System.IO.File]::ReadAllText((Resolve-Path "scripts\Test-StagingRlsPreflight.ps1").Path)
  $rhSrc = [System.IO.File]::ReadAllText((Resolve-Path "scripts\Invoke-StagingRlsRehearsal.ps1").Path)
  $cmSrc = [System.IO.File]::ReadAllText((Resolve-Path "scripts\StagingRls.Common.ps1").Path)

  $combinedPfSrc = $pfSrc + "`n" + $cmSrc
  $sqlMatches = [regex]::Matches($combinedPfSrc, '\$sql[A-Za-z0-9_]*\s*=\s*@''([\s\S]*?)''@')
  $mutatingSqlBlocks = @()
  foreach ($m in $sqlMatches) {
    $sqlBlock = $m.Groups[1].Value
    if ($sqlBlock -match '(?i)\b(CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|TRUNCATE|GRANT|REVOKE)\b') {
      $mutatingSqlBlocks += $sqlBlock
    }
  }
  if ($sqlMatches.Count -lt 5) {
    Add-FailResult "Expected >= 5 read-only SQL query blocks across Test-StagingRlsPreflight.ps1 + StagingRls.Common.ps1, found $($sqlMatches.Count)."
  } elseif ($mutatingSqlBlocks.Count -gt 0) {
    Add-FailResult "Read-only SQL check failed: mutating SQL statements found across preflight + shared helper."
  } else {
    Add-PassResult "Preflight + shared helper SQL query blocks ($($sqlMatches.Count)) contain no mutating SQL/DDL statements."
  }

  $hasSharedLifecycle = (
    $pfSrc -match 'StagingRls\.Common\.ps1' -and
    $rhSrc -match 'StagingRls\.Common\.ps1' -and
    $pfSrc -match 'Save-TrackedEnvState' -and
    $pfSrc -match 'Invoke-StagingRlsCleanup' -and
    $cmSrc -match 'ZeroFreeBSTR' -and
    $cmSrc -match 'Clear-History' -and
    $cmSrc -match 'Stop-Process'
  )
  if ($hasSharedLifecycle) {
    Add-PassResult "Preflight & rehearsal dot-source StagingRls.Common.ps1 and enforce env restore, SecureString zeroing, proxy PID stop, and history clear."
  } else {
    Add-FailResult "Preflight, rehearsal, or StagingRls.Common.ps1 is missing expected shared helper or cleanup lifecycle controls."
  }

  $adcDiscardSafe = (
    $pfSrc -match 'Assert-GcloudAdcReady' -and
    $rhSrc -match 'Assert-GcloudAdcReady' -and
    $cmSrc -match 'print-access-token"\)\s+-SuppressStderr\s+-DiscardOutput' -and
    $pfSrc -notmatch 'print-access-token' -and
    $rhSrc -notmatch 'print-access-token'
  )
  if ($adcDiscardSafe) {
    Add-PassResult "Google ADC token check always uses -SuppressStderr -DiscardOutput via Assert-GcloudAdcReady."
  } else {
    Add-FailResult "Google ADC print-access-token check must route through Assert-GcloudAdcReady with -SuppressStderr -DiscardOutput."
  }

  if ($null -ne $commonAst) {
    $commonFuncs = @($commonAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $maxAllowedComplexity = 15
    $overLimit = @()
    foreach ($fn in $commonFuncs) {
      $branchNodes = @($fn.Body.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.IfStatementAst]) -or
        ($n -is [System.Management.Automation.Language.ForStatementAst]) -or
        ($n -is [System.Management.Automation.Language.ForEachStatementAst]) -or
        ($n -is [System.Management.Automation.Language.WhileStatementAst]) -or
        ($n -is [System.Management.Automation.Language.CatchClauseAst]) -or
        ($n -is [System.Management.Automation.Language.SwitchStatementAst])
      }, $true))
      if ($branchNodes.Count -gt $maxAllowedComplexity) {
        $overLimit += "$($fn.Name)=$($branchNodes.Count)"
      }
    }
    $invokeFn = $commonFuncs | Where-Object { $_.Name -eq "Invoke-NativeSafe" } | Select-Object -First 1
    if ($null -eq $invokeFn) {
      Add-FailResult "Invoke-NativeSafe definition missing from StagingRls.Common.ps1."
    } elseif ($overLimit.Count -gt 0) {
      Add-FailResult "Shared functions exceed branch-complexity budget ($maxAllowedComplexity): $($overLimit -join ', ')"
    } else {
      Add-PassResult "All $($commonFuncs.Count) functions in StagingRls.Common.ps1 remain well within complexity limits (<= $maxAllowedComplexity)."
    }
  }
}

# -----------------------------------------------------------------------------
# 5. Execute Isolated Synthetic Tests on ACTUAL Preflight & Common AST Functions
# -----------------------------------------------------------------------------
Write-Host "`n[5/7] Executing isolated synthetic tests against actual preflight parser, env, and Invoke-NativeSafe functions..." -ForegroundColor Cyan
if ($null -eq $preflightAst -or $null -eq $commonAst) {
  Add-FailResult "Cannot execute AST function tests because preflight or common AST was unavailable."
} else {
  $fnAsts = @($preflightAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    ($node.Name -in @("Test-StagingRlsEnvEntries", "Test-StagingRlsDotEnvLines"))
  }, $true))
  $commonFnAsts = @($commonAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    ($node.Name -in @("Get-JsonProp", "Invoke-NativePiped", "Invoke-NativeDirect", "Invoke-NativeSafe"))
  }, $true))

  $envFnAst = $fnAsts | Where-Object { $_.Name -eq "Test-StagingRlsEnvEntries" } | Select-Object -First 1
  $dotEnvFnAst = $fnAsts | Where-Object { $_.Name -eq "Test-StagingRlsDotEnvLines" } | Select-Object -First 1
  $invokeSafeAst = $commonFnAsts | Where-Object { $_.Name -eq "Invoke-NativeSafe" } | Select-Object -First 1

  if ($null -eq $envFnAst -or $null -eq $dotEnvFnAst -or $null -eq $invokeSafeAst) {
    Add-FailResult "Failed locating required AST function definitions in preflight or StagingRls.Common.ps1."
  } else {
    $commonFnSrc = ($commonFnAsts | ForEach-Object { $_.Extent.Text }) -join "`n`n"
    $isolatedRunner = {
      param([string]$EnvFnSrc, [string]$DotEnvFnSrc, [string]$CommonFnSrc)
      Set-StrictMode -Version Latest
      $ErrorActionPreference = "Stop"

      . ([scriptblock]::Create($EnvFnSrc))
      . ([scriptblock]::Create($DotEnvFnSrc))
      . ([scriptblock]::Create($CommonFnSrc))

      $assertions = New-Object System.Collections.Generic.List[string]
      $synthSecrets = @(
        'SYNTH_SECRET_ALPHA_98765',
        'SYNTH_PASS_BETA_54321',
        'postgres://synthuser:synthpass@127.0.0.1:5432/fakedb',
        'my#secret#inside#quotes',
        'va\"lue#secret',
        'C:\\synth\\path\\secret_key'
      )

      function Assert-RedactedMessages {
        param([string]$Kind, [string]$Label, [object]$Result, [int]$ExpectedBlockers, [int]$ExpectedManuals)
        $bCount = @($Result.Blockers).Count
        $mCount = @($Result.ManualChecks).Count
        if ($bCount -ne $ExpectedBlockers) {
          throw "$Kind case '$Label' failed: expected $ExpectedBlockers blocker(s), got $bCount -> $($Result.Blockers -join '; ')"
        }
        if ($ExpectedManuals -ge 0 -and $mCount -ne $ExpectedManuals) {
          throw "$Kind case '$Label' failed: expected $ExpectedManuals manual check(s), got $mCount"
        }
        foreach ($msg in (@($Result.Blockers) + @($Result.ManualChecks))) {
          foreach ($sec in $synthSecrets) {
            if ($msg.Contains($sec)) {
              throw "REDACTION FAILURE in $Kind case '$Label': secret literal leaked in message."
            }
          }
        }
        $assertions.Add($Label)
      }

      function Assert-EnvCase {
        param([string]$Label, [object[]]$Entries, [int]$ExpectedBlockers, [int]$ExpectedManuals = -1)
        $res = Test-StagingRlsEnvEntries -EnvEntries $Entries
        Assert-RedactedMessages -Kind "ENV" -Label $Label -Result $res -ExpectedBlockers $ExpectedBlockers -ExpectedManuals $ExpectedManuals
      }

      function Assert-DotEnvCase {
        param([string]$Label, [string[]]$Lines, [int]$ExpectedBlockers, [int]$ExpectedManuals = -1)
        $res = Test-StagingRlsDotEnvLines -FileName ".env.synthetic" -Lines $Lines
        Assert-RedactedMessages -Kind "DOTENV" -Label $Label -Result $res -ExpectedBlockers $ExpectedBlockers -ExpectedManuals $ExpectedManuals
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

      # --- Invoke-NativeSafe Behavior Combination Tests (if node is available) ---
      if ($null -ne (Get-Command "node" -ErrorAction SilentlyContinue)) {
        $probeScript = "const fs=require('fs');const s=process.argv.includes('--read-stdin')?fs.readFileSync(0,'utf8').trim():'direct';process.stdout.write('OUT:'+s+'\n');process.stderr.write('ERR:'+s+'\n');const idx=process.argv.indexOf('--code');process.exit(idx>=0?Number(process.argv[idx+1]):0);"
        $tokenProbe = "process.stdout.write('ya29.SYNTH_ADC_TOKEN_DO_NOT_RETAIN\n');process.stderr.write('ADC_STDERR_NOISE\n');process.exit(0);"

        # 1. Direct, captured, stderr unsuppressed, exit 0
        $r1 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript)
        if ($r1.ExitCode -ne 0 -or (($r1.Output -join "|") -notmatch 'OUT:direct')) { throw "Invoke-NativeSafe case 1 (direct capture) failed." }
        $assertions.Add("Invoke-NativeSafe direct capture")

        # 2. Direct, captured, -SuppressStderr, exit 0
        $r2 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript) -SuppressStderr
        if ($r2.ExitCode -ne 0 -or (($r2.Output -join "|") -ne 'OUT:direct')) { throw "Invoke-NativeSafe case 2 (direct suppress stderr) failed." }
        $assertions.Add("Invoke-NativeSafe direct suppress stderr")

        # 3. Direct, -DiscardOutput, stderr unsuppressed, exit 0
        $r3 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript) -DiscardOutput
        if ($r3.ExitCode -ne 0 -or @($r3.Output).Count -ne 0) { throw "Invoke-NativeSafe case 3 (direct discard output) failed." }
        $assertions.Add("Invoke-NativeSafe direct discard output")

        # 4. Direct, -DiscardOutput -SuppressStderr (ADC token leak guard), exit 0
        $r4 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $tokenProbe) -SuppressStderr -DiscardOutput
        if ($r4.ExitCode -ne 0 -or @($r4.Output).Count -ne 0) { throw "Invoke-NativeSafe case 4 (ADC token discard) failed." }
        $assertions.Add("Invoke-NativeSafe ADC token discard")

        # 5. Piped stdin, captured, stderr unsuppressed, exit 0
        $r5 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript, "--", "--read-stdin") -StdinText "hello_pipe"
        if ($r5.ExitCode -ne 0 -or (($r5.Output -join "|") -notmatch 'OUT:hello_pipe')) { throw "Invoke-NativeSafe case 5 (piped capture) failed." }
        $assertions.Add("Invoke-NativeSafe piped capture")

        # 6. Piped stdin, captured, -SuppressStderr, exit 0
        $r6 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript, "--", "--read-stdin") -StdinText "hello_sup" -SuppressStderr
        if ($r6.ExitCode -ne 0 -or (($r6.Output -join "|") -ne 'OUT:hello_sup')) { throw "Invoke-NativeSafe case 6 (piped suppress stderr) failed." }
        $assertions.Add("Invoke-NativeSafe piped suppress stderr")

        # 7. Piped stdin, -DiscardOutput, stderr unsuppressed, exit 0
        $r7 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript, "--", "--read-stdin") -StdinText "hello_disc" -DiscardOutput
        if ($r7.ExitCode -ne 0 -or @($r7.Output).Count -ne 0) { throw "Invoke-NativeSafe case 7 (piped discard output) failed." }
        $assertions.Add("Invoke-NativeSafe piped discard output")

        # 8. Piped stdin, -DiscardOutput -SuppressStderr, non-zero exit 7
        $r8 = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript, "--", "--read-stdin", "--code", "7") -StdinText "hello_err" -SuppressStderr -DiscardOutput
        if ($r8.ExitCode -ne 7 -or @($r8.Output).Count -ne 0) { throw "Invoke-NativeSafe case 8 (piped discard nonzero exit) failed." }
        $assertions.Add("Invoke-NativeSafe piped discard nonzero exit")

        # 9. $ErrorActionPreference restoration under both Stop and SilentlyContinue + exception path
        $ErrorActionPreference = "Stop"
        $null = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-e", $probeScript, "--", "--code", "3") -SuppressStderr -DiscardOutput
        if ($ErrorActionPreference -ne "Stop") { throw "Invoke-NativeSafe failed restoring ErrorActionPreference=Stop." }
        $ErrorActionPreference = "SilentlyContinue"
        try { $null = Invoke-NativeSafe -FilePath "nonexistent_samgrove_cmd_xyz" } catch { }
        if ($ErrorActionPreference -ne "SilentlyContinue") { throw "Invoke-NativeSafe failed restoring ErrorActionPreference=SilentlyContinue after exception." }
        $ErrorActionPreference = "Stop"
        $assertions.Add("Invoke-NativeSafe ErrorActionPreference restoration")

        # 10. Get-JsonProp null-safety under StrictMode
        $objSample = [pscustomobject]@{ alpha = "ok" }
        if ((Get-JsonProp -Object $objSample -Name "alpha") -ne "ok" -or $null -ne (Get-JsonProp -Object $objSample -Name "missing") -or $null -ne (Get-JsonProp -Object $null -Name "alpha")) {
          throw "Get-JsonProp StrictMode check failed."
        }
        $assertions.Add("Get-JsonProp StrictMode")
      }

      return $assertions.Count
    }

    try {
      $passedAssertions = & $isolatedRunner $envFnAst.Extent.Text $dotEnvFnAst.Extent.Text $commonFnSrc
      Add-PassResult "Executed $passedAssertions isolated PowerShell 5.1 parser/env/redaction/Invoke-NativeSafe test groups successfully."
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
Write-Host "`n[7/7] Running offline Node syntax, direct Node dependency resolution, unit tests, and TypeScript check..." -ForegroundColor Cyan
if ($null -eq $commonAst -or -not (Test-Path -LiteralPath $commonHelperPath -PathType Leaf)) {
  Add-FailResult "Cannot load shared helper '$commonHelperPath' because it is missing or failed AST validation."
} else {
  . $commonHelperPath
  $hasNode = $null -ne (Get-Command "node" -ErrorAction SilentlyContinue)
  if (-not $hasNode) {
    Add-FailResult "Required tool 'node' is not on PATH."
  } else {
    $nodeVerRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @("-v")
    if ($null -ne $nodeVerRes.ExitCode -and $nodeVerRes.ExitCode -eq 0) {
      Add-PassResult ("Detected Node.js runtime: " + ($nodeVerRes.Output -join ""))
    } else {
      Add-FailResult ("node -v failed with exit code $($nodeVerRes.ExitCode).")
    }
  }

  $installHint = if (Test-Path -LiteralPath "bun.lock") {
    "Install local dependencies first with 'bun install --frozen-lockfile' (this repo uses bun.lock) or 'npm install' (including devDependencies; npm ci requires a package-lock.json)."
  } else {
    "Install local dependencies first with 'npm install' (including devDependencies)."
  }

  # Self-test: Verify dependency resolver recognizes manifest + direct Node entrypoints WITHOUT .bin shims,
  # invokes entrypoints directly via node, and fails closed on missing entrypoints, malformed JSON, or bad versions.
  $bunShimTestRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("samgrove_dep_test_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
  try {
    $tsxMockDir = Join-Path $bunShimTestRoot "node_modules\tsx\dist"
    $tscMockDir = Join-Path $bunShimTestRoot "node_modules\typescript\bin"
    [void](New-Item -Path $tsxMockDir -ItemType Directory -Force)
    [void](New-Item -Path $tscMockDir -ItemType Directory -Force)

    Set-Content -LiteralPath (Join-Path $bunShimTestRoot "node_modules\tsx\package.json") -Value '{"name":"tsx","version":"4.23.15","bin":"./dist/cli.mjs"}' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $tsxMockDir "cli.mjs") -Value "console.log('MOCK_TSX_OK');" -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $bunShimTestRoot "node_modules\typescript\package.json") -Value '{"name":"typescript","version":"7.0.2","bin":{"tsc":"./bin/tsc"}}' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $tscMockDir "tsc") -Value "console.log('MOCK_TSC_OK');" -Encoding Ascii

    $mockTsxRes = Resolve-LocalNodePackage -RootDir $bunShimTestRoot -PackageName "tsx" -EntrypointRelativePath "node_modules\tsx\dist\cli.mjs" -DeclaredRange "^4.23.15"
    $mockTscRes = Resolve-LocalNodePackage -RootDir $bunShimTestRoot -PackageName "typescript" -EntrypointRelativePath "node_modules\typescript\bin\tsc" -DeclaredRange "^7.0.2"
    if (-not $mockTsxRes.Valid -or -not $mockTscRes.Valid) {
      throw "No-.bin-shim resolution failed: tsx='$($mockTsxRes.Reason)', tsc='$($mockTscRes.Reason)'"
    }
    if ($hasNode) {
      $mockTsxRun = Invoke-NativeSafe -FilePath "node" -ArgumentList @($mockTsxRes.EntrypointPath)
      $mockTscRun = Invoke-NativeSafe -FilePath "node" -ArgumentList @($mockTscRes.EntrypointPath)
      if ($mockTsxRun.ExitCode -ne 0 -or $mockTscRun.ExitCode -ne 0 -or (($mockTsxRun.Output -join "") -ne "MOCK_TSX_OK") -or (($mockTscRun.Output -join "") -ne "MOCK_TSC_OK")) {
        throw "Direct Node invocation on mock no-.bin entrypoints failed."
      }
    }

    # Fail-closed check: missing entrypoint even when package.json exists
    Remove-Item -LiteralPath (Join-Path $tsxMockDir "cli.mjs") -Force
    $missingEntryRes = Resolve-LocalNodePackage -RootDir $bunShimTestRoot -PackageName "tsx" -EntrypointRelativePath "node_modules\tsx\dist\cli.mjs" -DeclaredRange "^4.23.15"
    if ($missingEntryRes.Valid) {
      throw "Resolver accepted package with missing executable entrypoint."
    }

    # Fail-closed check: malformed package.json
    Set-Content -LiteralPath (Join-Path $bunShimTestRoot "node_modules\tsx\package.json") -Value '{ invalid json' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $tsxMockDir "cli.mjs") -Value "console.log('ok');" -Encoding Ascii
    $badJsonRes = Resolve-LocalNodePackage -RootDir $bunShimTestRoot -PackageName "tsx" -EntrypointRelativePath "node_modules\tsx\dist\cli.mjs" -DeclaredRange "^4.23.15"
    if ($badJsonRes.Valid) {
      throw "Resolver accepted malformed package.json."
    }

    # Fail-closed check: version outside declared caret range
    Set-Content -LiteralPath (Join-Path $bunShimTestRoot "node_modules\tsx\package.json") -Value '{"name":"tsx","version":"3.9.0","bin":"./dist/cli.mjs"}' -Encoding Ascii
    $badVerRes = Resolve-LocalNodePackage -RootDir $bunShimTestRoot -PackageName "tsx" -EntrypointRelativePath "node_modules\tsx\dist\cli.mjs" -DeclaredRange "^4.23.15"
    if ($badVerRes.Valid) {
      throw "Resolver accepted incompatible package version 3.9.0 for ^4.23.15."
    }

    Add-PassResult "Offline no-.bin-shim dependency resolver self-test (valid entrypoints, direct node execution, missing entrypoint, malformed JSON, version mismatch) passed."
  } catch {
    Add-FailResult ("Offline no-.bin-shim dependency self-test failed: " + $_.Exception.Message)
  } finally {
    if (Test-Path -LiteralPath $bunShimTestRoot) {
      Remove-Item -LiteralPath $bunShimTestRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
  }

  $declaredTsxRange = $null
  $declaredTscRange = $null
  try {
    $rootPkg = (Get-Content -LiteralPath "package.json" -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
    $depsObj = Get-JsonProp -Object $rootPkg -Name "dependencies"
    $devDepsObj = Get-JsonProp -Object $rootPkg -Name "devDependencies"
    $declaredTsxRange = [string](Get-JsonProp -Object $depsObj -Name "tsx")
    $declaredTscRange = [string](Get-JsonProp -Object $devDepsObj -Name "typescript")
    if ([string]::IsNullOrWhiteSpace($declaredTsxRange) -or [string]::IsNullOrWhiteSpace($declaredTscRange)) {
      throw "Missing tsx or typescript version range in package.json."
    }
  } catch {
    Add-FailResult ("Failed reading package.json dependency declarations: " + $_.Exception.Message)
  }

  if ($hasNode) {
    $mjsCheck = Invoke-NativeSafe -FilePath "node" -ArgumentList @("--check", "scripts\staging-rls-provision.mjs")
    if ($null -ne $mjsCheck.ExitCode -and $mjsCheck.ExitCode -eq 0) {
      Add-PassResult "node --check scripts\staging-rls-provision.mjs succeeded."
    } else {
      Add-FailResult ("node --check failed (exit $($mjsCheck.ExitCode)): " + ($mjsCheck.Output -join " | "))
    }
  }

  if (-not [string]::IsNullOrWhiteSpace($declaredTsxRange)) {
    $tsxPkg = Resolve-LocalNodePackage -RootDir "." -PackageName "tsx" -EntrypointRelativePath "node_modules\tsx\dist\cli.mjs" -DeclaredRange $declaredTsxRange
    if (-not $tsxPkg.Valid) {
      Add-FailResult "Local dependency 'tsx' validation failed ($($tsxPkg.Reason)). $installHint"
    } elseif (-not $hasNode) {
      Add-FailResult "Cannot run tsx unit tests directly because 'node' is not on PATH."
    } else {
      Add-PassResult "Verified local package $($tsxPkg.Reason) (declared $declaredTsxRange, no .bin shim required)."
      $offlineTests = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tsxPkg.EntrypointPath, "--test", "src\domain\stagingPreflightLogic.test.ts", "src\domain\domainLogic.test.ts")
      if ($null -ne $offlineTests.ExitCode -and $offlineTests.ExitCode -eq 0) {
        Add-PassResult "Direct Node unit tests (node node_modules\tsx\dist\cli.mjs --test src\domain\stagingPreflightLogic.test.ts src\domain\domainLogic.test.ts) passed."
      } else {
        Add-FailResult ("Direct Node unit tests failed (exit $($offlineTests.ExitCode)): " + (($offlineTests.Output | Select-Object -Last 10) -join " | "))
      }
    }
  }

  if (-not [string]::IsNullOrWhiteSpace($declaredTscRange)) {
    $tscPkg = Resolve-LocalNodePackage -RootDir "." -PackageName "typescript" -EntrypointRelativePath "node_modules\typescript\bin\tsc" -DeclaredRange $declaredTscRange
    if (-not $tscPkg.Valid) {
      Add-FailResult "Local devDependency 'typescript' validation failed ($($tscPkg.Reason)). $installHint"
    } elseif (-not $hasNode) {
      Add-FailResult "Cannot run TypeScript check directly because 'node' is not on PATH."
    } else {
      Add-PassResult "Verified local package $($tscPkg.Reason) (declared $declaredTscRange, no .bin shim required)."
      $lintRes = Invoke-NativeSafe -FilePath "node" -ArgumentList @($tscPkg.EntrypointPath, "--noEmit")
      if ($null -ne $lintRes.ExitCode -and $lintRes.ExitCode -eq 0) {
        Add-PassResult "Direct Node TypeScript check (node node_modules\typescript\bin\tsc --noEmit) passed."
      } else {
        Add-FailResult ("Direct Node TypeScript check failed (exit $($lintRes.ExitCode)): " + (($lintRes.Output | Select-Object -Last 10) -join " | "))
      }
    }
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
