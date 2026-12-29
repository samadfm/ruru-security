// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Placeholder token the admin replaces with the SHA-256 fingerprint verified
 * from the server installer output or Settings -> Certificates on a trusted
 * localhost session.
 */
export const TRUST_FINGERPRINT_PLACEHOLDER = '<PASTE_CONSOLE_CA_SHA256_FROM_SERVER>';

/**
 * Builds a PowerShell command that downloads the Console CA certificate,
 * verifies its SHA-256 hash against the out-of-band fingerprint pasted by the
 * administrator, aborts on mismatch, and installs ONLY into the current user's
 * Trusted Root store (never the machine store).
 */
export function buildConsoleCATrustCommand(origin: string): string {
  const cleanOrigin = origin.replace(/\/+$/, '');
  return [
    `$expected = '${TRUST_FINGERPRINT_PLACEHOLDER}'`,
    `$ca = Join-Path $env:TEMP 'ruru-console-ca.crt'`,
    `curl.exe -kfsSL "${cleanOrigin}/api/v1/ca/console.crt" -o $ca`,
    `if ($LASTEXITCODE -ne 0) { throw 'Download failed' }`,
    `$actual = ((certutil.exe -hashfile $ca SHA256 | Select-Object -Skip 1 -First 1) -replace '\\s','').ToLowerInvariant()`,
    `$want = ($expected -replace '[:\\s-]','').ToLowerInvariant()`,
    `if ($actual.Length -ne 64 -or $actual -ne $want) { Remove-Item -LiteralPath $ca -Force -ErrorAction SilentlyContinue; throw "Console CA SHA-256 mismatch (got $actual)" }`,
    `certutil.exe -user -addstore Root $ca`,
  ].join('; ');
}

/**
 * Returns the recommended LAN `.local` console URL for passkeys when a real
 * non-localhost console_rp_id is configured, or null when unavailable (F8:
 * never fabricate a placeholder hostname).
 */
export function lanHostnameHint(consoleRpId?: string, port?: string): string | null {
  const rp = (consoleRpId ?? '').trim().toLowerCase();
  if (!rp || rp === 'localhost') {
    return null;
  }
  const host = rp.includes('.') ? rp : `${rp}.local`;
  const cleanPort = (port ?? '').trim();
  if (!cleanPort || cleanPort === '443') {
    return `https://${host}`;
  }
  return `https://${host}:${cleanPort}`;
}
