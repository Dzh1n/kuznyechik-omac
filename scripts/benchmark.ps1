#   powershell -ExecutionPolicy Bypass -File scripts\benchmark.ps1 [-Size 104857600]
param([int64]$Size = 104857600)

$exe = ".\bin\crypto_system.exe"
if (!(Test-Path $exe)) {
    Write-Host "Сначала соберите проект: build.bat" -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Force -Path data, logs | Out-Null
$bytes = New-Object byte[] $Size
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
[IO.File]::WriteAllBytes("$PWD\bench_src.bin", $bytes)

if (!(Test-Path "data\program_hash.txt")) { & $exe | Out-Null }

$sw = [Diagnostics.Stopwatch]::StartNew()
& $exe -e x bench_src.bin bench_enc.bin | Out-Null
$sw.Stop()
"{0} байт: шифрование {1} мс, {2:N1} МиБ/с" -f $Size, $sw.ElapsedMilliseconds, ($Size / 1MB / $sw.Elapsed.TotalSeconds)

$sw = [Diagnostics.Stopwatch]::StartNew()
& $exe -d x bench_enc.bin bench_dec.bin | Out-Null
$sw.Stop()
"{0} байт: расшифровывание {1} мс, {2:N1} МиБ/с" -f $Size, $sw.ElapsedMilliseconds, ($Size / 1MB / $sw.Elapsed.TotalSeconds)

if ((Get-FileHash bench_src.bin).Hash -eq (Get-FileHash bench_dec.bin).Hash) { "round-trip: ok" } else { "round-trip: FAIL" }

Remove-Item bench_src.bin, bench_enc.bin, bench_dec.bin
