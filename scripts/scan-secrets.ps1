# Pre-commit scan: secrets and real private addresses in working copy.
# Heuristic, not a guarantee. Usage: .\scripts\scan-secrets.ps1
# Exit 1 on high-risk findings. ASCII-only: no PS 5.1 encoding issues.
#
# Precision notes:
#  - password pattern requires a QUOTED LITERAL, so os.Getenv() is not flagged;
#  - lines containing Getenv are skipped entirely;
#  - a line marked with "scan-ok" is suppressed (mock credentials only);
#  - anonymized fixtures keep RFC1918-shaped pseudonyms: warnings are expected.

$ErrorActionPreference = 'Stop'
$root = (Get-Location).Path

$skipDir = '\\(\.git|bin|output|inbox|inbox_raw|sanitized|private|secrets|node_modules|generated|generated-big|g1|g2)(\\|$)'
$skipExt = @('.exe','.dll','.so','.dylib','.png','.jpg','.jpeg','.gif','.pdf',
             '.docx','.xlsx','.zip','.gz','.tmp')

# \x22 = double quote, \x27 = single quote, \x60 = backtick.
$q = '[\x22\x27\x60]'
$nq = '[^\x22\x27\x60]'

$highPatterns = @(
    @{ Name = 'password_literal';  Re = ('(?i)(password|passwd|pwd)\s*[:=]\s*' + $q + $nq + '{4,}' + $q) },
    @{ Name = 'secret_literal';    Re = ('(?i)(secret|api[_-]?key|apikey|token)\s*[:=]\s*' + $q + '[A-Za-z0-9_\-]{8,}' + $q) },
    @{ Name = 'private_key_block'; Re = '-----BEGIN [A-Z ]*PRIVATE KEY-----' },
    @{ Name = 'bearer_token';      Re = '(?i)bearer\s+[A-Za-z0-9_\-\.]{16,}' },
    @{ Name = 'device_creds';      Re = ('(?i)(IDECO|UG|PT)_(PASSWORD|TOKEN|SECRET)\s*[:=]\s*' + $q + $nq + '{4,}' + $q) }
)

$warnPatterns = @(
    @{ Name = 'private_10';      Re = '\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b' },
    @{ Name = 'private_192_168'; Re = '\b192\.168\.\d{1,3}\.\d{1,3}\b' },
    @{ Name = 'private_172';     Re = '\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b' }
)

$files = @(Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
    $p = $_.FullName
    if ($p -match $skipDir) { return $false }
    if ($skipExt -contains $_.Extension.ToLower()) { return $false }
    if ($_.Name -eq 'scan-secrets.ps1') { return $false }
    return $true
})

$high = New-Object System.Collections.ArrayList
$warn = New-Object System.Collections.ArrayList

foreach ($f in $files) {
    $rel = $f.FullName.Substring($root.Length + 1)
    $lines = @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        if ($null -eq $line) { continue }
        $text = [string]$line
        if ($text.Length -eq 0) { continue }
        if ($text -match 'scan-ok') { continue }
        if ($text -match 'Getenv') { continue }
        foreach ($p in $highPatterns) {
            if ($text -match $p.Re) {
                [void]$high.Add(("{0}  [{1}]" -f $rel, $p.Name))
            }
        }
        foreach ($p in $warnPatterns) {
            if ($text -match $p.Re) {
                [void]$warn.Add(("{0}  [{1}]" -f $rel, $p.Name))
            }
        }
    }
}

Write-Host ("Files scanned: {0}" -f $files.Count)
Write-Host ""

if ($warn.Count -gt 0) {
    Write-Host ("WARNINGS ({0}): RFC1918-shaped addresses" -f $warn.Count) -ForegroundColor Yellow
    Write-Host "Anonymized fixtures keep shifted private pseudonyms - expected."
    $warn | Select-Object -Unique -First 30 | ForEach-Object { Write-Host ("  " + $_) }
    Write-Host ""
}

if ($high.Count -gt 0) {
    Write-Host ("HIGH RISK ({0}): quoted secret literals" -f $high.Count) -ForegroundColor Red
    $high | Select-Object -Unique | ForEach-Object { Write-Host ("  " + $_) }
    Write-Host ""
    Write-Host "Review each line. Mock credentials may be marked with a scan-ok comment." -ForegroundColor Yellow
    Write-Host "Real credentials must be removed or moved to private/." -ForegroundColor Red
    exit 1
}

Write-Host "No high-risk findings." -ForegroundColor Green
Write-Host "Heuristic only: review the commit contents yourself before pushing."
exit 0