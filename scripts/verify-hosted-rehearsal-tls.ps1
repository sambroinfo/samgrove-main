[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
$ca = Join-Path $PSScriptRoot '..\certificates\supabase-prod-ca.crt'
$ca = [System.IO.Path]::GetFullPath($ca)

if (-not (Test-Path -LiteralPath $psql)) { throw "PostgreSQL 17 psql.exe not found at: $psql" }
if (-not (Test-Path -LiteralPath $ca)) { throw "Supabase CA certificate not found at: $ca" }

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ca)
if ($cert.Subject -notmatch 'Supabase Root 2021 CA' -or $cert.NotAfter -le [DateTime]::UtcNow) {
  throw 'CA certificate subject or validity check failed.'
}

# Let libpq prompt securely. Never put the password in PowerShell variables.
Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
$env:PGSSLMODE = 'verify-full'
$env:PGSSLROOTCERT = $ca

try {
  # Return a single machine-readable row so formatting/alignment cannot cause false failures.
  $sql = "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity) AS public_forced_rls, (SELECT count(*) FROM pg_policies WHERE schemaname='public' AND policyname LIKE 'samgrove_runtime_read_%') AS broad_runtime_read_policies;"
  $output = & $psql -X -W -A -t -F '|' -h 'aws-1-ap-southeast-1.pooler.supabase.com' -p 5432 -U 'postgres.ytregjrsemufnkedmffw' -d postgres -v ON_ERROR_STOP=1 -c '\conninfo' -c $sql 2>&1
  $exitCode = $LASTEXITCODE
  $output | ForEach-Object { Write-Host $_ }
  if ($exitCode -ne 0) { throw "Hosted rehearsal PostgreSQL verification failed (psql exit $exitCode)." }

  $combined = $output -join [Environment]::NewLine
  if ($combined -notmatch '(?i)SSL connection') {
    throw 'Database checks passed, but psql did not report an SSL client connection. TLS verification is NOT confirmed.'
  }
  if ($combined -notmatch '(?m)^27\|0\s*$') {
    throw 'TLS is verified, but the machine-readable RLS result was not exactly 27|0.'
  }

  Write-Host 'PASS: psql reports an SSL client connection; verify-full CA/hostname validation succeeded.'
  Write-Host 'PASS: hosted rehearsal has 27/27 public tables FORCE RLS and 0 broad runtime-read policies.'
}
finally {
  Remove-Item Env:PGPASSWORD, Env:PGSSLMODE, Env:PGSSLROOTCERT -ErrorAction SilentlyContinue
}
