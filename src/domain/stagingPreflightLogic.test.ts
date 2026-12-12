import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildPgScramSha256Verifier } from '../../scripts/staging-rls-provision.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '../..');

const SYNTH_SECRETS = [
  'SYNTH_SECRET_ALPHA_98765',
  'SYNTH_PASS_BETA_54321',
  'postgres://synthuser:synthpass@127.0.0.1:5432/fakedb',
  'my#secret#inside#quotes',
  'va\\"lue#secret',
  'C:\\\\synth\\\\path\\\\secret_key',
];

/**
 * Exact offline TypeScript model of Test-StagingRlsEnvEntries from scripts/Test-StagingRlsPreflight.ps1.
 */
function evaluateProcessEnvEntries(entries: Array<{ Name: string; Value: string | null | undefined }>) {
  const blockers: string[] = [];
  const manualChecks: string[] = [];

  for (const entry of entries) {
    if (!entry || !entry.Name) continue;
    const name = String(entry.Name);
    const isNullVal = entry.Value === null || entry.Value === undefined;
    const val = isNullVal ? '' : String(entry.Value);
    const hasVal = !isNullVal && val.trim().length > 0;
    const upper = name.toUpperCase();

    if (upper === 'SAMGROVE_RLS_ENFORCED') {
      if (val.length === 0) continue;
      if (val.trim().length === 0) {
        blockers.push(`ENV[${name}]: SAMGROVE_RLS_ENFORCED contains a whitespace-only value (fail closed).`);
        continue;
      }
      const envNorm = val.trim().toLowerCase();
      if (envNorm === 'true' || envNorm === '1' || envNorm === 'yes') {
        blockers.push(`ENV[${name}]: SAMGROVE_RLS_ENFORCED is enabled; must remain unset/disabled during preflight.`);
      } else if (envNorm !== 'false' && envNorm !== '0' && envNorm !== 'no' && envNorm !== 'off') {
        blockers.push(`ENV[${name}]: SAMGROVE_RLS_ENFORCED has unrecognized or ambiguous value (fail closed).`);
      }
      continue;
    }

    if (upper.startsWith('SAMGROVE_RLS_')) {
      if (hasVal) {
        blockers.push(`ENV[${name}]: Pre-existing RLS secret/parameter detected in shell environment; clear before preflight.`);
      }
      continue;
    }

    if (upper.startsWith('STAGING_')) {
      if (/(SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL)/i.test(name) && hasVal) {
        blockers.push(`ENV[${name}]: Pre-existing staging secret/credential detected in shell environment; clear before preflight.`);
      } else if (hasVal) {
        manualChecks.push(`ENV[${name}]: Non-empty STAGING_* configuration present; verify it is non-sensitive and intended.`);
      }
      continue;
    }

    if (upper.startsWith('SQL_')) {
      if (/(PASSWORD|SECRET|KEY|TOKEN|URI|URL)/i.test(name) && hasVal) {
        blockers.push(`ENV[${name}]: Pre-existing database credential variable set in shell environment; clear dev/prod SQL credentials before preflight.`);
      } else if (upper === 'SQL_HOST' && hasVal && val.trim() !== '127.0.0.1' && val.trim() !== 'localhost') {
        blockers.push(`ENV[${name}]: Non-loopback SQL_HOST pre-set in shell environment.`);
      } else if (upper === 'SQL_DB_NAME' && hasVal && val.trim() !== 'samgrove_rls_staging') {
        blockers.push(`ENV[${name}]: SQL_DB_NAME pre-set to a database other than samgrove_rls_staging.`);
      } else if (hasVal) {
        manualChecks.push(`ENV[${name}]: SQL_* configuration variable present; confirm non-production target.`);
      }
      continue;
    }

    if (upper === 'PGPASSWORD') {
      if (hasVal) {
        blockers.push(`ENV[PGPASSWORD]: Pre-existing PGPASSWORD detected in shell environment (will be preserved/restored by preflight, but lingering dev/prod credentials must be cleared before execution).`);
      }
      continue;
    }

    if (upper === 'PLATFORM_OWNER_EMAIL') {
      if (hasVal) {
        manualChecks.push(`ENV[PLATFORM_OWNER_EMAIL]: Platform owner email config variable is set (non-secret); verify it matches the intended test identity.`);
      }
      continue;
    }

    if (
      (upper === 'SAMGROVE_LICENSE_PRIVATE_KEY' || upper === 'FIREBASE_PRIVATE_KEY' || upper === 'DATABASE_URL') &&
      hasVal
    ) {
      blockers.push(`ENV[${name}]: Production/private signing or DB connection variable detected in shell environment.`);
      continue;
    }

    if ((upper === 'PGPASSFILE' || upper === 'PGSERVICE' || upper === 'PGOPTIONS' || upper === 'PGSYSCONFDIR') && hasVal) {
      manualChecks.push(`ENV[${name}]: PostgreSQL client override variable is set in environment; confirm it does not redirect auth or session options.`);
    }
  }

  return { blockers, manualChecks };
}

/**
 * Exact offline TypeScript model of Test-StagingRlsDotEnvLines from scripts/Test-StagingRlsPreflight.ps1.
 */
function evaluateDotEnvLines(fileName: string, lines: Array<string | null>) {
  const blockers: string[] = [];
  const manualChecks: string[] = [];

  lines.forEach((rawLine, index) => {
    const lineNo = index + 1;
    const trimmed = rawLine === null ? '' : rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;

    if (/-----BEGIN\s+[A-Z0-9\s]*PRIVATE KEY-----/i.test(trimmed)) {
      blockers.push(`FILE[${fileName}:${lineNo}]: Private key block detected inside .env file (prohibited).`);
      return;
    }

    const kvMatch = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!kvMatch) {
      manualChecks.push(`FILE[${fileName}:${lineNo}]: Non-standard line format could not be parsed as KEY=VALUE; inspect manually without exposing secrets.`);
      return;
    }

    const k = kvMatch[1];
    const kUpper = k.toUpperCase();
    const vRaw = kvMatch[2].trim();
    let vMalformed = false;
    let vClean = '';

    if (vRaw.startsWith('"')) {
      let escaped = false;
      let closeIdx = -1;
      for (let idx = 1; idx < vRaw.length; idx++) {
        const ch = vRaw[idx];
        if (escaped) {
          escaped = false;
          continue;
        }
        if (ch === '\\') {
          escaped = true;
          continue;
        }
        if (ch === '"') {
          closeIdx = idx;
          break;
        }
      }
      if (closeIdx < 0 || escaped) {
        vMalformed = true;
        vClean = vRaw.slice(1).trim();
      } else {
        vClean = vRaw.slice(1, closeIdx).trim();
        const trailing = vRaw.slice(closeIdx + 1).trim();
        if (trailing.length > 0 && !trailing.startsWith('#')) {
          vMalformed = true;
        }
      }
    } else if (vRaw.startsWith("'")) {
      const closeIdx = vRaw.length >= 2 ? vRaw.indexOf("'", 1) : -1;
      if (closeIdx < 0) {
        vMalformed = true;
        vClean = vRaw.slice(1).trim();
      } else {
        vClean = vRaw.slice(1, closeIdx).trim();
        const trailing = vRaw.slice(closeIdx + 1).trim();
        if (trailing.length > 0 && !trailing.startsWith('#')) {
          vMalformed = true;
        }
      }
    } else {
      if (vRaw.startsWith('#')) {
        vClean = '';
      } else {
        const commentMatch = vRaw.match(/^(.*?)\s+#.*$/);
        vClean = commentMatch ? commentMatch[1].trim() : vRaw;
      }
    }

    const vHasVal = vClean.trim().length > 0;

    if (kUpper === 'SAMGROVE_RLS_ENFORCED') {
      const vNorm = vClean.toLowerCase();
      if (vMalformed) {
        blockers.push(`FILE[${fileName}:${lineNo}]: SAMGROVE_RLS_ENFORCED has malformed quoting/trailing syntax (fail closed).`);
      } else if (vNorm === 'true' || vNorm === '1' || vNorm === 'yes') {
        blockers.push(`FILE[${fileName}:${lineNo}]: SAMGROVE_RLS_ENFORCED is enabled in file.`);
      } else if (!['', 'false', '0', 'no', 'off'].includes(vNorm)) {
        blockers.push(`FILE[${fileName}:${lineNo}]: SAMGROVE_RLS_ENFORCED has unrecognized or ambiguous value (fail closed).`);
      }
    } else if (
      ['SAMGROVE_RLS_CONTEXT_SECRET', 'SAMGROVE_LICENSE_PRIVATE_KEY', 'FIREBASE_PRIVATE_KEY', 'STAGING_RLS_SECRET', 'STAGING_RUNTIME_PASSWORD'].includes(kUpper) &&
      (vHasVal || vMalformed)
    ) {
      blockers.push(`FILE[${fileName}:${lineNo}]: Prohibited secret/signing key variable '${k}' is populated on disk.`);
    } else if (
      (['SQL_PASSWORD', 'SQL_ADMIN_PASSWORD', 'PGPASSWORD', 'DATABASE_URL'].includes(kUpper) ||
        /^SQL_.*(PASSWORD|SECRET|KEY|TOKEN|URI|URL)$/i.test(k)) &&
      (vHasVal || vMalformed)
    ) {
      blockers.push(`FILE[${fileName}:${lineNo}]: Database credential variable '${k}' is populated on disk.`);
    } else if (
      (kUpper.startsWith('SAMGROVE_RLS_') || kUpper.startsWith('STAGING_')) &&
      /(SECRET|PASSWORD|TOKEN|KEY)/i.test(k) &&
      (vHasVal || vMalformed)
    ) {
      blockers.push(`FILE[${fileName}:${lineNo}]: Sensitive variable '${k}' is populated on disk.`);
    } else if (['SQL_HOST', 'SQL_DB_NAME', 'SQL_USER', 'SQL_ADMIN_USER'].includes(kUpper) && (vHasVal || vMalformed)) {
      if (vMalformed) {
        manualChecks.push(`FILE[${fileName}:${lineNo}]: '${k}' has malformed quoting/trailing syntax; inspect manually without exposing secrets.`);
      } else if (kUpper === 'SQL_DB_NAME' && vClean !== 'samgrove_rls_staging') {
        manualChecks.push(`FILE[${fileName}:${lineNo}]: '${k}' is set to a non-staging database name; verify it is not used during staging rehearsal.`);
      } else {
        manualChecks.push(`FILE[${fileName}:${lineNo}]: '${k}' is defined in file; confirm rehearsal overrides or skips it cleanly.`);
      }
    }
  });

  return { blockers, manualChecks };
}

function assertRedacted(messages: string[], contextLabel: string) {
  for (const msg of messages) {
    for (const secret of SYNTH_SECRETS) {
      assert.equal(msg.includes(secret), false, `${contextLabel} leaked secret literal into output: ${msg}`);
    }
  }
}

test('buildPgScramSha256Verifier produces valid RFC 5802 SCRAM-SHA-256 verifier without plaintext leakage', () => {
  const secret = 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0';
  const fixedSalt = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const verifier = buildPgScramSha256Verifier(secret, fixedSalt, 4096);

  assert.match(verifier, /^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/);
  assert.equal(verifier.includes(secret), false);

  const deterministic = buildPgScramSha256Verifier(secret, fixedSalt, 4096);
  assert.equal(verifier, deterministic);

  assert.throws(() => buildPgScramSha256Verifier('too-short', fixedSalt, 4096));
  assert.throws(() => buildPgScramSha256Verifier('has whitespace 123456789012', fixedSalt, 4096));
  assert.throws(() => buildPgScramSha256Verifier('non-ascii-\u00e9-password-123456', fixedSalt, 4096));
  assert.throws(() => buildPgScramSha256Verifier(secret, Buffer.from('short'), 4096));
  assert.throws(() => buildPgScramSha256Verifier(secret, fixedSalt, 1024));
});

test('Isolated live environment check handles absent, null, empty, whitespace, enabled/disabled, ambiguous, and credential vars fail-closed', () => {
  // Absent & null & empty allowed
  assert.equal(evaluateProcessEnvEntries([{ Name: 'APP_API_KEY', Value: SYNTH_SECRETS[0] }]).blockers.length, 0);
  assert.equal(evaluateProcessEnvEntries([{ Name: 'SAMGROVE_RLS_ENFORCED', Value: null }]).blockers.length, 0);
  assert.equal(evaluateProcessEnvEntries([{ Name: 'SAMGROVE_RLS_ENFORCED', Value: undefined }]).blockers.length, 0);
  assert.equal(evaluateProcessEnvEntries([{ Name: 'SAMGROVE_RLS_ENFORCED', Value: '' }]).blockers.length, 0);

  // Whitespace-only blocked fail-closed
  for (const ws of [' ', '   ', '\t', '\r\n']) {
    const res = evaluateProcessEnvEntries([{ Name: 'SAMGROVE_RLS_ENFORCED', Value: ws }]);
    assert.equal(res.blockers.length, 1, `Expected whitespace-only value ${JSON.stringify(ws)} to block`);
  }

  // Disabled variants allowed
  for (const disabled of ['false', 'FALSE', '0', 'no', 'NO', 'off', 'OFF', ' false ']) {
    const res = evaluateProcessEnvEntries([{ Name: 'SAMGROVE_RLS_ENFORCED', Value: disabled }]);
    assert.equal(res.blockers.length, 0, `Expected disabled value ${disabled} to pass`);
  }

  // Enabled & ambiguous variants blocked
  for (const bad of ['true', 'TRUE', '1', 'yes', 'YES', ' true ', '\t1\n', 'maybe', '2', 'on', 'enabled', 'trueish', 'false # comment', 'invalid']) {
    const res = evaluateProcessEnvEntries([{ Name: 'SAMGROVE_RLS_ENFORCED', Value: bad }]);
    assert.equal(res.blockers.length, 1, `Expected enabled/ambiguous value ${JSON.stringify(bad)} to block`);
    assertRedacted(res.blockers, `Env SAMGROVE_RLS_ENFORCED=${bad}`);
  }

  // Duplicate entries never bypass
  const dup = evaluateProcessEnvEntries([
    { Name: 'SAMGROVE_RLS_ENFORCED', Value: 'false' },
    { Name: 'SAMGROVE_RLS_ENFORCED', Value: 'true' },
  ]);
  assert.equal(dup.blockers.length, 1);

  // Generic SQL & private credentials (case-insensitive)
  for (const varName of [
    'SQL_CUSTOM_TOKEN',
    'sql_signing_secret',
    'SQL_REPLICA_KEY',
    'SQL_BACKUP_URI',
    'SQL_RO_URL',
    'SQL_AUTH_PASSWORD',
    'PGPASSWORD',
    'DATABASE_URL',
    'SAMGROVE_LICENSE_PRIVATE_KEY',
    'FIREBASE_PRIVATE_KEY',
    'SAMGROVE_RLS_CONTEXT_SECRET',
    'STAGING_RLS_SECRET',
    'STAGING_RUNTIME_PASSWORD',
  ]) {
    const res = evaluateProcessEnvEntries([{ Name: varName, Value: SYNTH_SECRETS[0] }]);
    assert.equal(res.blockers.length, 1, `Expected ${varName} to trigger blocker`);
    assertRedacted(res.blockers, `Env ${varName}`);
  }

  // Non-credential variables remain unblocked
  const harmless = evaluateProcessEnvEntries([
    { Name: 'APP_API_KEY', Value: SYNTH_SECRETS[0] },
    { Name: 'NODE_ENV', Value: 'development' },
  ]);
  assert.equal(harmless.blockers.length, 0);
});

test('Isolated .env* parser handles quotes, escapes, inline comments, duplicates across files, malformed syntax, and credentials fail-closed', () => {
  // Empty and comments
  assert.equal(
    evaluateDotEnvLines('.env.test', ['', '   ', '# comment', 'SAMGROVE_RLS_ENFORCED=', 'SAMGROVE_RLS_ENFORCED=#c']).blockers.length,
    0
  );

  // Disabled forms
  assert.equal(
    evaluateDotEnvLines('.env.test', [
      'SAMGROVE_RLS_ENFORCED=false',
      'export SAMGROVE_RLS_ENFORCED=FALSE',
      'SAMGROVE_RLS_ENFORCED="0"',
      "SAMGROVE_RLS_ENFORCED='no'",
      'SAMGROVE_RLS_ENFORCED=off # safe inline comment',
    ]).blockers.length,
    0
  );

  // Enabled / inline comments / # without space / malformed quotes / escapes
  const failCases: Array<[string, string[]]> = [
    ['unquoted true', ['SAMGROVE_RLS_ENFORCED=true']],
    ['uppercase TRUE', ['SAMGROVE_RLS_ENFORCED=TRUE']],
    ['true with inline comment', ['SAMGROVE_RLS_ENFORCED=true # comment']],
    ['numeric 1', ['SAMGROVE_RLS_ENFORCED=1']],
    ['yes quoted with inline comment', ['SAMGROVE_RLS_ENFORCED="yes" # comment']],
    ['no whitespace before # fails closed', ['SAMGROVE_RLS_ENFORCED=true#comment']],
    ['false#comment without whitespace fails closed', ['SAMGROVE_RLS_ENFORCED=false#comment']],
    ['malformed trailing text after double quote', ['SAMGROVE_RLS_ENFORCED="false" junk']],
    ['malformed trailing text after single quote', ["SAMGROVE_RLS_ENFORCED='false' junk"]],
    ['unclosed double quote', ['SAMGROVE_RLS_ENFORCED="false']],
    ['escaped trailing quote makes unclosed', ['SAMGROVE_RLS_ENFORCED="false\\"']],
    ['single-quoted apostrophe fails closed', ["SAMGROVE_RLS_ENFORCED='can't'"]],
    ['ambiguous value fails closed', ['SAMGROVE_RLS_ENFORCED=maybe']],
    ['duplicate true then false', ['SAMGROVE_RLS_ENFORCED=true', 'SAMGROVE_RLS_ENFORCED=false']],
    ['duplicate false then true', ['SAMGROVE_RLS_ENFORCED=false', 'SAMGROVE_RLS_ENFORCED=true']],
    ['escaped double quote secret', [`SQL_CUSTOM_TOKEN="${SYNTH_SECRETS[4]}"`]],
    ['escaped backslash secret', [`SQL_BACKUP_URI="${SYNTH_SECRETS[5]}"`]],
    ['hash inside quoted secret', [`SQL_PASSWORD="${SYNTH_SECRETS[3]}"`]],
    ['case-insensitive sql credential', [`sql_custom_token=${SYNTH_SECRETS[0]}`]],
    ['database url with synthetic credentials', [`DATABASE_URL=${SYNTH_SECRETS[2]}`]],
  ];

  for (const [label, lines] of failCases) {
    const res = evaluateDotEnvLines('.env.synthetic', lines);
    assert.ok(res.blockers.length >= 1, `Expected case '${label}' to fail closed with >= 1 blocker`);
    assertRedacted(res.blockers, label);
    assertRedacted(res.manualChecks, label);
  }

  // Multi-file scan duplicates (order-independent)
  const multiA = [
    ...evaluateDotEnvLines('.env', ['SAMGROVE_RLS_ENFORCED=true']).blockers,
    ...evaluateDotEnvLines('.env.local', ['SAMGROVE_RLS_ENFORCED=false']).blockers,
  ];
  const multiB = [
    ...evaluateDotEnvLines('.env', ['SAMGROVE_RLS_ENFORCED=false']).blockers,
    ...evaluateDotEnvLines('.env.local', ['SAMGROVE_RLS_ENFORCED=true']).blockers,
  ];
  assert.equal(multiA.length, 1);
  assert.equal(multiB.length, 1);
});

test('Static PowerShell 5.1 encoding, syntax, read-only SQL, lifecycle cleanup, and doc parity invariants hold', () => {
  const entrypointScripts = [
    'scripts/Test-StagingRlsPreflight.ps1',
    'scripts/Invoke-StagingRlsRehearsal.ps1',
    'scripts/Verify-StagingRlsReadiness.ps1',
  ];
  const psScripts = ['scripts/StagingRls.Common.ps1', ...entrypointScripts];

  for (const relPath of psScripts) {
    const buf = fs.readFileSync(path.join(ROOT_DIR, relPath));
    // Verify no UTF-8 or UTF-16 BOM
    assert.equal(buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf, false, `${relPath} must not have UTF-8 BOM`);
    assert.equal((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff), false, `${relPath} must not have UTF-16 BOM`);
    // Verify pure 7-bit ASCII
    for (let i = 0; i < buf.length; i++) {
      assert.ok(buf[i] <= 0x7f, `${relPath} contains non-ASCII byte 0x${buf[i].toString(16)} at offset ${i}`);
    }

    const src = buf.toString('ascii');
    if (entrypointScripts.includes(relPath)) {
      assert.match(src, /Set-StrictMode -Version Latest/);
    }
    assert.equal(src.includes('.FullName') && /proxyCmd\.FullName/.test(src), false, `${relPath} must not use $proxyCmd.FullName`);
    if (relPath !== 'scripts/Verify-StagingRlsReadiness.ps1') {
      assert.equal(/\$PSStyle\b|-AsHashtable\b/.test(src), false, `${relPath} must not use PowerShell 7-only features`);
    } else {
      const nonDetectorLines = src
        .split(/\r?\n/)
        .filter((line) => !line.includes('rawText -match') && !line.includes('Add-FailResult') && !line.includes('VariablePath') && !line.includes('ParameterName'))
        .join('\n');
      assert.equal(/\$PSStyle\b|-AsHashtable\b/.test(nonDetectorLines), false, `${relPath} must not use PowerShell 7-only features outside detector checks`);
    }
  }

  const commonSrc = fs.readFileSync(path.join(ROOT_DIR, 'scripts/StagingRls.Common.ps1'), 'utf8');
  assert.match(commonSrc, /function Invoke-NativePiped/);
  assert.match(commonSrc, /function Invoke-NativeDirect/);
  assert.match(commonSrc, /function Invoke-NativeSafe/);
  assert.match(commonSrc, /\[switch\]\$DiscardOutput/);
  assert.match(commonSrc, /print-access-token"\)\s+-SuppressStderr\s+-DiscardOutput/);
  assert.match(commonSrc, /\$proxyCmd\.Source/);
  assert.match(commonSrc, /IPGlobalProperties/);
  assert.match(commonSrc, /ZeroFreeBSTR/);
  assert.match(commonSrc, /Clear-History/);
  assert.match(commonSrc, /Stop-Process/);

  const preflightSrc = fs.readFileSync(path.join(ROOT_DIR, 'scripts/Test-StagingRlsPreflight.ps1'), 'utf8');
  assert.match(preflightSrc, /StagingRls\.Common\.ps1/);
  assert.match(preflightSrc, /\$PSScriptRoot/);
  assert.match(preflightSrc, /function Test-StagingRlsEnvEntries/);
  assert.match(preflightSrc, /function Test-StagingRlsDotEnvLines/);
  assert.match(preflightSrc, /\[string\]::IsNullOrEmpty\(\$val\)/);
  assert.match(preflightSrc, /\^SQL_\.\*\(PASSWORD\|SECRET\|KEY\|TOKEN\|URI\|URL\)\$/);
  assert.match(preflightSrc, /originalEnvState/);
  assert.match(preflightSrc, /Save-TrackedEnvState/);
  assert.match(preflightSrc, /Invoke-StagingRlsCleanup/);
  assert.match(preflightSrc, /Assert-GcloudAdcReady/);
  assert.equal(/print-access-token/.test(preflightSrc), false, 'Preflight must call Assert-GcloudAdcReady rather than direct print-access-token');

  const combinedPreflightSqlSrc = `${preflightSrc}\n${commonSrc}`;
  const sqlBlocks = [...combinedPreflightSqlSrc.matchAll(/\$sql[A-Za-z0-9_]*\s*=\s*@'([\s\S]*?)'@/g)].map((m) => m[1]);
  assert.ok(sqlBlocks.length >= 5, `Expected >= 5 SQL query blocks across preflight + common helper, got ${sqlBlocks.length}`);
  for (const sqlBlock of sqlBlocks) {
    assert.equal(
      /\b(CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|TRUNCATE|GRANT|REVOKE)\b/i.test(sqlBlock),
      false,
      `Preflight SQL block must be strictly read-only: ${sqlBlock.slice(0, 80)}`
    );
  }

  const rehearsalSrc = fs.readFileSync(path.join(ROOT_DIR, 'scripts/Invoke-StagingRlsRehearsal.ps1'), 'utf8');
  assert.match(rehearsalSrc, /StagingRls\.Common\.ps1/);
  assert.match(rehearsalSrc, /\$PSScriptRoot/);
  assert.match(rehearsalSrc, /Resolve-CloudSqlProxyExecutable/);
  assert.match(rehearsalSrc, /Assert-LoopbackPortAvailable/);
  assert.match(rehearsalSrc, /Assert-GcloudAdcReady/);
  assert.equal(/print-access-token/.test(rehearsalSrc), false, 'Rehearsal must call Assert-GcloudAdcReady rather than direct print-access-token');
  assert.match(rehearsalSrc, /\$tsxCli\s*=\s*Join-Path[^\r\n]*node_modules\\tsx\\dist\\cli\.mjs/);
  assert.match(rehearsalSrc, /-FilePath\s+"node"\s+-ArgumentList\s+@\(\$tsxCli,\s*"-"\)/);
  assert.equal(/--no-install[",\s]+tsx/.test(rehearsalSrc), false, "Rehearsal must not depend on npx tsx shims");
  assert.match(rehearsalSrc, /pg_auth_members/);
  assert.match(rehearsalSrc, /pg_default_acl/);
  assert.match(rehearsalSrc, /originalEnvState/);
  assert.match(rehearsalSrc, /Invoke-StagingRlsCleanup/);
  assert.match(rehearsalSrc, /0002_least_privilege_runtime_role_down\.sql[\s\S]*0001_rls_policies_down\.sql/);

  const verifierSrc = fs.readFileSync(path.join(ROOT_DIR, 'scripts/Verify-StagingRlsReadiness.ps1'), 'utf8');
  assert.match(verifierSrc, /StagingRls\.Common\.ps1/);
  assert.match(verifierSrc, /Invoke-NativeSafe case 4 \(ADC token discard\)/);
  assert.match(verifierSrc, /Invoke-NativeSafe ErrorActionPreference restoration/);

  const winDoc = fs.readFileSync(path.join(ROOT_DIR, 'docs/WINDOWS_STAGING_RLS_EXECUTION.md'), 'utf8');
  assert.match(winDoc, /Verify-StagingRlsReadiness\.ps1/);
  assert.match(winDoc, /Test-StagingRlsPreflight\.ps1/);
  assert.match(winDoc, /Invoke-StagingRlsRehearsal\.ps1/);
  assert.match(winDoc, /staging-rls-provision\.mjs/);
  assert.match(winDoc, /\| \*\*Rollback Scope\*\* \|/);

  const rehearsalDoc = fs.readFileSync(path.join(ROOT_DIR, 'docs/STAGING_RLS_REHEARSAL.md'), 'utf8');
  assert.match(rehearsalDoc, /Verify-StagingRlsReadiness\.ps1/);
  assert.match(rehearsalDoc, /Test-StagingRlsPreflight\.ps1/);
  assert.match(rehearsalDoc, /Invoke-StagingRlsRehearsal\.ps1/);
});
