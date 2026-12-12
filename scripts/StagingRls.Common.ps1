<#
.SYNOPSIS
  Shared Windows PowerShell 5.1 helpers for SAMGROVE PostgreSQL RLS preflight,
  rehearsal, and readiness verification scripts.

.DESCRIPTION
  Contains strictly non-mutating infrastructure helpers shared across:
    - scripts\Test-StagingRlsPreflight.ps1
    - scripts\Invoke-StagingRlsRehearsal.ps1
    - scripts\Verify-StagingRlsReadiness.ps1

  Designed for Windows PowerShell 5.1 (Desktop) with Set-StrictMode -Version Latest,
  pure 7-bit ASCII encoding (no BOM), low per-function cognitive complexity (<= 15),
  and fail-closed secret/ADC-token handling.
#>

function Disable-StagingRlsPsReadLineHistory {
  if (-not (Get-Module -Name PSReadLine)) {
    return
  }
  $psrlCmd = Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue
  if ($psrlCmd -and $psrlCmd.Parameters.ContainsKey("HistorySaveStyle")) {
    Set-PSReadLineOption -HistorySaveStyle SaveNothing
    return
  }
  Write-Warning "Older PSReadLine detected; avoid pasting secrets into interactive prompts."
}

function Get-JsonProp {
  param(
    [Parameter()][object]$Object,
    [Parameter(Mandatory = $true)][string]$Name
  )
  if ($null -eq $Object) {
    return $null
  }
  $matched = $Object.PSObject.Properties.Match($Name)
  if ($null -ne $matched -and $matched.Count -gt 0) {
    return $matched[0].Value
  }
  return $null
}

function Invoke-NativePiped {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][string]$StdinText = "",
    [Parameter()][bool]$SuppressStderr = $false,
    [Parameter()][bool]$DiscardOutput = $false
  )
  if ($DiscardOutput -and $SuppressStderr) {
    $StdinText | & $FilePath @ArgumentList >$null 2>$null
    return @()
  }
  if ($DiscardOutput) {
    $StdinText | & $FilePath @ArgumentList >$null
    return @()
  }
  if ($SuppressStderr) {
    return @($StdinText | & $FilePath @ArgumentList 2>$null)
  }
  return @($StdinText | & $FilePath @ArgumentList)
}

function Invoke-NativeDirect {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][bool]$SuppressStderr = $false,
    [Parameter()][bool]$DiscardOutput = $false
  )
  if ($DiscardOutput -and $SuppressStderr) {
    & $FilePath @ArgumentList >$null 2>$null
    return @()
  }
  if ($DiscardOutput) {
    & $FilePath @ArgumentList >$null
    return @()
  }
  if ($SuppressStderr) {
    return @(& $FilePath @ArgumentList 2>$null)
  }
  return @(& $FilePath @ArgumentList)
}

function Invoke-NativeSafe {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][AllowNull()][object]$StdinText = $null,
    [switch]$SuppressStderr,
    [switch]$DiscardOutput
  )
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $rawOut = if ($null -ne $StdinText) {
      Invoke-NativePiped -FilePath $FilePath -ArgumentList $ArgumentList -StdinText ([string]$StdinText) -SuppressStderr ([bool]$SuppressStderr) -DiscardOutput ([bool]$DiscardOutput)
    } else {
      Invoke-NativeDirect -FilePath $FilePath -ArgumentList $ArgumentList -SuppressStderr ([bool]$SuppressStderr) -DiscardOutput ([bool]$DiscardOutput)
    }
    $exitCode = $LASTEXITCODE
    $cleanOut = if ($DiscardOutput) { @() } else { @($rawOut | Where-Object { $null -ne $_ }) }
    return @{
      ExitCode = $exitCode
      Output   = $cleanOut
    }
  } finally {
    $ErrorActionPreference = $prevEap
  }
}

function Save-TrackedEnvState {
  param(
    [Parameter(Mandatory = $true)][string[]]$VarNames
  )
  $state = @{}
  foreach ($varName in $VarNames) {
    $envItemPath = "Env:$varName"
    if (Test-Path $envItemPath) {
      $state[$varName] = @{
        Existed = $true
        Value   = (Get-Item -Path $envItemPath).Value
      }
    } else {
      $state[$varName] = @{
        Existed = $false
        Value   = $null
      }
    }
  }
  return $state
}

function Restore-TrackedEnvState {
  param(
    [Parameter(Mandatory = $true)][hashtable]$OriginalEnvState,
    [Parameter(Mandatory = $true)][string[]]$VarNames,
    [Parameter(Mandatory = $true)]$CleanupFailures
  )
  foreach ($varName in $VarNames) {
    try {
      if (-not $OriginalEnvState.ContainsKey($varName)) {
        continue
      }
      $orig = $OriginalEnvState[$varName]
      if ($orig.Existed) {
        Set-Item -Path ("Env:" + $varName) -Value $orig.Value -ErrorAction Stop
      } elseif (Test-Path ("Env:" + $varName)) {
        Remove-Item -Path ("Env:" + $varName) -ErrorAction Stop
      }
      $orig.Value = $null
    } catch {
      $CleanupFailures.Add("Failed restoring Env:${varName}: $($_.Exception.Message)")
    }
  }
}

function Set-PgPasswordFromSecureString {
  param(
    [Parameter(Mandatory = $true)][System.Security.SecureString]$SecureValue
  )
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

function Resolve-CloudSqlProxyExecutable {
  param(
    [Parameter()][string]$AbortPrefix = "ABORT"
  )
  $proxyCmd = Get-Command cloud-sql-proxy, cloud-sql-proxy.exe, cloud_sql_proxy.exe -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($proxyCmd) {
    return $proxyCmd.Source
  }
  if (Test-Path ".\cloud-sql-proxy.exe") {
    return (Resolve-Path ".\cloud-sql-proxy.exe").Path
  }
  throw "${AbortPrefix}: cloud-sql-proxy.exe not found on PATH or repository root."
}

function Assert-LoopbackPortAvailable {
  param(
    [Parameter(Mandatory = $true)][int]$Port,
    [Parameter()][string]$AbortPrefix = "ABORT"
  )
  if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    $existingListeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
    if ($existingListeners.Count -gt 0) {
      throw "${AbortPrefix}: Loopback port $Port is already listening (PID $($existingListeners[0].OwningProcess))."
    }
    return
  }
  $activeListeners = @([System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq $Port })
  if ($activeListeners.Count -gt 0) {
    throw "${AbortPrefix}: Loopback port $Port is already listening."
  }
}

function Assert-GcloudAdcReady {
  param(
    [Parameter()][string]$AbortPrefix = "ABORT"
  )
  $adcCheck = Invoke-NativeSafe -FilePath "gcloud" -ArgumentList @("auth", "application-default", "print-access-token") -SuppressStderr -DiscardOutput
  if ($adcCheck.ExitCode -ne 0) {
    throw "${AbortPrefix}: Google Cloud ADC token missing or expired. Run 'gcloud auth application-default login'."
  }
}

function Test-LoopbackPortConnectable {
  param(
    [Parameter(Mandatory = $true)][int]$Port
  )
  $tcp = $null
  try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect("127.0.0.1", $Port)
    return $true
  } catch {
    return $false
  } finally {
    if ($tcp) {
      $tcp.Dispose()
    }
  }
}

function Start-LoopbackCloudSqlProxy {
  param(
    [Parameter(Mandatory = $true)][string]$ProxyExe,
    [Parameter(Mandatory = $true)][string]$InstanceConnectionName,
    [Parameter(Mandatory = $true)][int]$Port,
    [Parameter(Mandatory = $true)][string]$LogPrefix,
    [Parameter(Mandatory = $true)]$TempFiles,
    [Parameter()][string]$AbortPrefix = "ABORT"
  )
  $runSuffix = "{0}_{1}" -f $PID, ([guid]::NewGuid().ToString("N").Substring(0, 8))
  $tempRoot = if ([string]::IsNullOrWhiteSpace($env:TEMP)) { [System.IO.Path]::GetTempPath() } else { $env:TEMP }
  $proxyOutLog = Join-Path $tempRoot "${LogPrefix}_out_${runSuffix}.log"
  $proxyErrLog = Join-Path $tempRoot "${LogPrefix}_err_${runSuffix}.log"
  $TempFiles.Add($proxyOutLog)
  $TempFiles.Add($proxyErrLog)

  Write-Host "`nStarting isolated loopback Cloud SQL Auth Proxy on 127.0.0.1:$Port..." -ForegroundColor Cyan
  $proxyProc = Start-Process -FilePath $ProxyExe `
    -ArgumentList @($InstanceConnectionName, "--address", "127.0.0.1", "--port", "$Port") `
    -RedirectStandardOutput $proxyOutLog `
    -RedirectStandardError $proxyErrLog `
    -PassThru -NoNewWindow

  $proxyReady = $false
  for ($attempt = 0; $attempt -lt 50; $attempt++) {
    $proxyProc.Refresh()
    if ($proxyProc.HasExited) {
      throw "${AbortPrefix}: cloud-sql-proxy exited early (code $($proxyProc.ExitCode))."
    }
    if (Test-LoopbackPortConnectable -Port $Port) {
      $proxyReady = $true
      break
    }
    Start-Sleep -Milliseconds 300
  }
  if (-not $proxyReady) {
    throw "${AbortPrefix}: Timed out waiting for Cloud SQL Auth Proxy on 127.0.0.1:$Port."
  }
  Write-Host "  Proxy ready (PID $($proxyProc.Id))." -ForegroundColor Green
  return @{
    Process = $proxyProc
    OutLog  = $proxyOutLog
    ErrLog  = $proxyErrLog
  }
}

function Get-PostgresLoggingFlagMap {
  param(
    [Parameter(Mandatory = $true)][string]$ErrorMessage
  )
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
  if ($flagsRes.ExitCode -ne 0) {
    throw $ErrorMessage
  }
  $flagsRes.Output | ForEach-Object { Write-Host "  $_" }

  $flagMap = @{}
  foreach ($line in $flagsRes.Output) {
    if ("$line" -match '^([^=]+)=(.*)$') {
      $flagMap[$Matches[1]] = $Matches[2].Trim()
    }
  }
  return $flagMap
}

function Stop-OwnedProxyProcess {
  param(
    [Parameter()][object]$ProxyProcess,
    [Parameter(Mandatory = $true)]$CleanupFailures
  )
  if ($null -eq $ProxyProcess) {
    return
  }
  try {
    $ProxyProcess.Refresh()
    if (-not $ProxyProcess.HasExited) {
      Stop-Process -Id $ProxyProcess.Id -Force -ErrorAction Stop
      if (-not $ProxyProcess.WaitForExit(5000)) {
        $CleanupFailures.Add("cloud-sql-proxy PID $($ProxyProcess.Id) did not exit within 5000ms.")
      }
    }
  } catch {
    $CleanupFailures.Add("Failed stopping cloud-sql-proxy PID $($ProxyProcess.Id): $($_.Exception.Message)")
  }
}

function Remove-OwnedTempFiles {
  param(
    [Parameter(Mandatory = $true)]$TempFiles,
    [Parameter(Mandatory = $true)]$CleanupFailures
  )
  foreach ($tf in $TempFiles) {
    if (-not ($tf -and (Test-Path $tf))) {
      continue
    }
    try {
      Remove-Item -Path $tf -Force -ErrorAction Stop
      if (Test-Path $tf) {
        $CleanupFailures.Add("Temporary file still present after deletion: $tf")
      }
    } catch {
      $CleanupFailures.Add("Failed deleting temporary file ${tf}: $($_.Exception.Message)")
    }
  }
}

function Invoke-StagingRlsCleanup {
  param(
    [Parameter(Mandatory = $true)][hashtable]$OriginalEnvState,
    [Parameter(Mandatory = $true)][string[]]$TrackedEnvVars,
    [Parameter()][System.Security.SecureString]$AdminSecure,
    [Parameter()][object]$ProxyProcess,
    [Parameter(Mandatory = $true)]$TempFiles,
    [Parameter(Mandatory = $true)]$CleanupFailures
  )
  Restore-TrackedEnvState -OriginalEnvState $OriginalEnvState -VarNames $TrackedEnvVars -CleanupFailures $CleanupFailures

  try {
    if ($AdminSecure) {
      $AdminSecure.Dispose()
    }
  } catch {
    $CleanupFailures.Add("Failed disposing SecureString `$AdminSecure: $($_.Exception.Message)")
  }

  Stop-OwnedProxyProcess -ProxyProcess $ProxyProcess -CleanupFailures $CleanupFailures
  Remove-OwnedTempFiles -TempFiles $TempFiles -CleanupFailures $CleanupFailures

  try {
    Clear-History -ErrorAction Stop
  } catch {
    $CleanupFailures.Add("Failed clearing PowerShell history: $($_.Exception.Message)")
  }
}
