# scripts/make-public.ps1
# Build the public staging tree from the private working copy.
# Allowlist-based: only listed paths are copied, then closed modules and
# forbidden artifacts are removed. Public docs are taken from docs/public/
# and mapped to the staging root and docs/.
#
# Usage:
#   .\scripts\make-public.ps1                 # build staging next to repo
#   .\scripts\make-public.ps1 -Verify         # also build+vet+test+scan inside
#
# ASCII-only on purpose: PowerShell 5.1 reads .ps1 without BOM as ANSI.

param(
    [string]$Dst = '',
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'
$src = (Get-Location).Path
if ($Dst -eq '') { $Dst = Join-Path (Split-Path $src -Parent) 'ngfw-migrator-public' }

Write-Host ('source : ' + $src)
Write-Host ('staging: ' + $Dst)

if (Test-Path $Dst) { Remove-Item -Recurse -Force $Dst }
New-Item -ItemType Directory -Force -Path $Dst | Out-Null

# ---- 1. root files -------------------------------------------------------
$allowFiles = @('go.mod', '.gitignore', '.gitattributes')
foreach ($f in $allowFiles) {
    $p = Join-Path $src $f
    if (Test-Path $p) { Copy-Item $p (Join-Path $Dst $f) }
}

# ---- 2. allowed code and data directories --------------------------------
$allowDirs = @(
    'internal\intake', 'internal\ir', 'internal\legacy', 'internal\source',
    'internal\synth', 'internal\ideco', 'internal\idecomock', 'internal\journal',
    'internal\agent', 'internal\llm', 'internal\evtstream',
    'cmd\legacygen', 'cmd\synthgen', 'cmd\migparse', 'cmd\convert',
    'cmd\ideco-agent', 'cmd\ideco-inspect', 'cmd\ideco-mock',
    'cmd\agent-demo', 'cmd\evt-analyzer',
    'scripts', 'testdata'
)
foreach ($d in $allowDirs) {
    $p = Join-Path $src $d
    if (Test-Path $p) {
        $t = Join-Path $Dst $d
        New-Item -ItemType Directory -Force -Path (Split-Path $t -Parent) | Out-Null
        Copy-Item -Recurse $p $t
    }
}

# ---- 3. public docs: docs/public/* -> staging root and docs/ -------------
$pub = Join-Path $src 'docs\public'
New-Item -ItemType Directory -Force -Path (Join-Path $Dst 'docs') | Out-Null
if (Test-Path $pub) {
    foreach ($n in @('DESIGN.md', 'CLOSED.md', 'SECURITY.md')) {
        $p = Join-Path $pub $n
        if (Test-Path $p) { Copy-Item $p (Join-Path $Dst ('docs\' + $n)) }
    }
    $r = Join-Path $pub 'README.md'
    if (Test-Path $r) { Copy-Item $r (Join-Path $Dst 'README.md') }
} else {
    Write-Host 'WARNING: docs/public not found; staging has no README/docs' -ForegroundColor Yellow
}

# ---- 4. remove closed modules --------------------------------------------
$closed = @(
    'internal\llm\normalize.go',
    'internal\llm\normalize_test.go',
    'internal\ideco_plan', 'internal\plan', 'internal\run',
    'internal\ui', 'internal\anon',
    'cmd\migrator', 'cmd\migrator-ui', 'cmd\pananon'
)
foreach ($c in $closed) {
    $p = Join-Path $Dst $c
    if (Test-Path $p) { Remove-Item -Recurse -Force $p }
}

# ---- 5. remove forbidden artifacts ---------------------------------------
Get-ChildItem -Path $Dst -Recurse -File | Where-Object {
    $_.Name -match 'anon_report\.json$' -or $_.Name -match 'LAUP' -or
    $_.Extension -in @('.exe', '.pdf', '.docx', '.xlsx', '.png')
} | Remove-Item -Force
Remove-Item -Recurse -Force (Join-Path $Dst 'testdata\source') -ErrorAction SilentlyContinue

# ---- 6. write CI workflow --------------------------------------------------
$wfDir = Join-Path $Dst '.github\workflows'
New-Item -ItemType Directory -Force -Path $wfDir | Out-Null
@'
name: go
on: [push, pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go build ./...
      - run: go vet ./...
      - run: go test ./... -count=1
      - name: race detector (Linux provides a C compiler)
        run: |
          CGO_ENABLED=1 go test ./internal/evtstream -count=1 -race
          CGO_ENABLED=1 go test ./internal/agent -count=1 -race
          CGO_ENABLED=1 go test ./internal/ideco -count=1 -race
'@ | Set-Content -Path (Join-Path $wfDir 'go.yml') -Encoding ASCII

# ---- 7. write LICENSE (MIT) ------------------------------------------------
@'
MIT License

Copyright (c) 2026 Mikhail Goloshumov

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'@ | Set-Content -Path (Join-Path $Dst 'LICENSE') -Encoding ASCII

Write-Host ''
Write-Host 'staging ready.'
Write-Host 'closed modules removed: ideco_plan, plan, run, ui, anon, llm/normalize'
Write-Host 'next: review tree, then inside staging run:'
Write-Host '  go build ./... ; go vet ./... ; go test ./... -count=1'
Write-Host '  .\scripts\scan-secrets.ps1'

# ---- 8. optional in-staging verification ----------------------------------
if ($Verify) {
    Push-Location $Dst
    try {
        go build ./...
        if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
        go vet ./...
        if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
        go test ./... -count=1
        if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
        Write-Host 'VERIFY: build, vet, test OK inside staging' -ForegroundColor Green
    }
    finally { Pop-Location }
}