Set-StrictMode -Version Latest

function Invoke-NativeSafeCapture {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][string]$StdinText = $null,
    [switch]$SuppressStderr
  )
  if ($null -ne $StdinText) {
    if ($SuppressStderr) { return @($StdinText | & $FilePath @ArgumentList 2>$null) }
    return @($StdinText | & $FilePath @ArgumentList)
  }
  if ($SuppressStderr) { return @(& $FilePath @ArgumentList 2>$null) }
  return @(& $FilePath @ArgumentList)
}

function Invoke-NativeSafeDiscard {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][string]$StdinText = $null,
    [switch]$SuppressStderr
  )
  if ($null -ne $StdinText) {
    if ($SuppressStderr) { $StdinText | & $FilePath @ArgumentList 2>$null | Out-Null }
    else { $StdinText | & $FilePath @ArgumentList | Out-Null }
    return
  }
  if ($SuppressStderr) { & $FilePath @ArgumentList 2>$null | Out-Null; return }
  & $FilePath @ArgumentList | Out-Null
}

function Invoke-NativeSafe {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][string]$StdinText = $null,
    [switch]$SuppressStderr,
    [switch]$DiscardOutput
  )
  $previousErrorActionPreference = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $invokeArgs = @{
      FilePath = $FilePath
      ArgumentList = $ArgumentList
      StdinText = $StdinText
      SuppressStderr = $SuppressStderr
    }
    if ($DiscardOutput) {
      Invoke-NativeSafeDiscard @invokeArgs
      $rawOutput = @()
    } else {
      $rawOutput = @(Invoke-NativeSafeCapture @invokeArgs)
    }
    $exitCode = $LASTEXITCODE
    return @{
      ExitCode = $exitCode
      Output = @($rawOutput | Where-Object { $null -ne $_ })
    }
  } finally {
    $ErrorActionPreference = $previousErrorActionPreference
  }
}
