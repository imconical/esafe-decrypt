# Build the single-file decryptor: dist\esafe-decrypt.exe
# By default the exe carries no key and reads esafe-key.bin from its own directory at runtime.
# Use -WithKey only for a private build that embeds esafe-key.bin (do not publish it).
param([switch]$WithKey)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
}
if (-not (Test-Path $csc)) { throw 'csc.exe (.NET Framework 4.x) not found' }

$build = Join-Path $root '.tmp\build'
New-Item -ItemType Directory -Force $build | Out-Null
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null

$keyFile = Join-Path $root 'esafe-key.bin'
$keyExpr = 'null'
if ($WithKey) {
    if (-not (Test-Path $keyFile)) { throw "Missing key file: $keyFile" }
    $key = [IO.File]::ReadAllBytes($keyFile)
    if ($key.Length -ne 512) { throw "Key length is not 512 bytes: $($key.Length)" }
    $keyExpr = 'new byte[] { ' + (($key | ForEach-Object { '0x{0:x2}' -f $_ }) -join ', ') + ' }'
}
$gen = Join-Path $build 'KeyData.cs'
"internal static class KeyData { internal static readonly byte[] Key = $keyExpr; }" |
    Set-Content -Path $gen -Encoding utf8

$exe = Join-Path $dist 'esafe-decrypt.exe'
& $csc /nologo /target:winexe /optimize+ /codepage:65001 "/out:$exe" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
    (Join-Path $root 'esafe-decrypt.cs') $gen
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed' }

$mode = if ($keyExpr -eq 'null') { 'no embedded key' } else { 'key embedded' }
"Built $exe ({0:N0} bytes, {1})" -f (Get-Item $exe).Length, $mode
