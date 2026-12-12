Set-StrictMode -Version Latest

function Invoke-NativeSafeCapture {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter()][string[]]$ArgumentList = @(),
    [Parameter()][string]$StdinText = $null,
    [switch]$SuppressStderr
  )

  if ($null -ne $StdinText) {
    if ($SuppressStderr) { $rawOutput = @($StdinText | & $FilePath @ArgumentList 2>$null) }
    else { $rawOutput = @($StdinText | & $FilePath @ArgumentList) }
  } elseif ($SuppressStderr) {
    $rawOutput = @(& $FilePath @ArgumentList 2>$null)
  } else {
    $rawOutput = @(& $FilePath @ArgumentList)
  }

  $nativeExitCode = $LASTEXITCODE
  return @{
    ExitCode = $nativeExitCode
    Output = @($rawOutput | Where-Object { $null -ne $_ })
  }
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
  } elseif ($SuppressStderr) {
    & $FilePath @ArgumentList 2>$null | Out-Null
  } else {
    & $FilePath @ArgumentList | Out-Null
  }

  return $LASTEXITCODE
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
      $exitCode = Invoke-NativeSafeDiscard @invokeArgs
      $rawOutput = @()
    } else {
      $capture = Invoke-NativeSafeCapture @invokeArgs
      $exitCode = $capture.ExitCode
      $rawOutput = @($capture.Output)
    }

    return @{
      ExitCode = $exitCode
      Output = @($rawOutput | Where-Object { $null -ne $_ })
    }
  } finally {
    $ErrorActionPreference = $previousErrorActionPreference
  }
}
