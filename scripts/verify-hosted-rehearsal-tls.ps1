[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
$ca = Join-Path $PSScriptRoot '..\certificates\supabase-prod-ca.crt'
$ca = [System.IO.Path]::GetFullPath($ca)

if (-not (Test-Path -LiteralPath $psql)) {
  throw "PostgreSQL 17 psql.exe not found at: $psql"
}
if (-not (Test-Path -LiteralPath $ca)) {
  throw "Supabase CA certificate not found at: $ca"
}

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ca)
if ($cert.Subject -notmatch 'Supabase Root 2021 CA' -or $cert.NotAfter -le [DateTime]::UtcNow) {
  throw 'CA certificate subject or validity check failed.'
}

$secure = Read-Host 'Rehearsal Supabase postgres password (hidden; never paste it into ChatGPT)' -AsSecureString
$ptr = [IntPtr]::Zero
$plain = $null
try {
  $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
  if ([string]::IsNullOrWhiteSpace($plain)) { throw 'Password cannot be empty.' }

  $env:PGPASSWORD = $plain
  $env:PGSSLMODE = 'verify-full'
  $env:PGSSLROOTCERT = $ca

  & $psql -X -h 'aws-1-ap-southeast-1.pooler.supabase.com' -p 5432 -U 'postgres.ytregjrsemufnkedmffw' -d postgres -v ON_ERROR_STOP=1 -c "SELECT current_database() AS db, current_user AS db_user, current_setting('server_version') AS server_version, ssl, version AS tls_version, cipher FROM pg_stat_ssl WHERE pid=pg_backend_pid(); SELECT count(*) AS public_forced_rls FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity; SELECT count(*) AS broad_runtime_read_policies FROM pg_policies WHERE schemaname='public' AND policyname LIKE 'samgrove_runtime_read_%';"
  if ($LASTEXITCODE -ne 0) { throw "Hosted rehearsal PostgreSQL verification failed (psql exit $LASTEXITCODE)." }
  Write-Host 'PASS: TLS verify-full connection and hosted rehearsal checks completed.'
}
finally {
  Remove-Item Env:PGPASSWORD, Env:PGSSLMODE, Env:PGSSLROOTCERT -ErrorAction SilentlyContinue
  $plain = $null
  if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
  if ($null -ne $secure) { $secure.Dispose() }
}
