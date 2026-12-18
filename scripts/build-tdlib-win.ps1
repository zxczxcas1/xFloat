# Собрать tdjson.dll (TDLib) для установщика Windows — на машине сборки Windows.
#
# Та же версия и тот же архив, что у Linux (scripts/build-tdlib.sh) и мака
# (brew tdlib 1.8.71): с ней служба проверена. Сумма архива сверяется ДО
# распаковки. Зависимости (OpenSSL 3, zlib, gperf) — из vcpkg на
# закреплённом теге; сборка — по инструкции TDLib для Windows (cmake +
# MSVC из Visual Studio Build Tools).
#
# Результат — каталог вывода (по умолчанию build\tdlib-win) с tdjson.dll и
# её dll-соседями (libssl-3-x64.dll, libcrypto-3-x64.dll, z.dll или zlib1.dll):
# установщик кладёт их рядом с xfloat-agent.exe, отпечатки всех пишет
# scripts\win-pins.ps1, служба сверяет их перед загрузкой (tg_user.rs).
#
# Сборка долгая (полчаса-час) — результат стоит кэшировать.
#
#   powershell -File scripts\build-tdlib-win.ps1 [-Out build\tdlib-win]
param([string]$Out = "")
$ErrorActionPreference = 'Stop'

$Ver = '1.8.71'
$Sha = 'ca92c4f7f984ca2105c7870d13cee5855a3f935a3d46c081ed9fd8a417d1c1ae'
$Url = "https://github.com/tdlib/td/archive/refs/tags/v$Ver.tar.gz"
# vcpkg — закреплённый тег: порты OpenSSL/zlib/gperf не «плывут» от сборки к сборке.
# 2025.01.13 умер: его msys2-runtime-3.5.4-2 убрали со всех зеркал (404) —
# тег держать свежим, раз в год-полтора поднимать.
$VcpkgTag = '2026.10.16'

$Root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = Join-Path $Root 'build\tdlib-win' }

if ((Test-Path "$Out\tdjson.dll") -and ((Get-Content "$Out\VERSION" -ErrorAction SilentlyContinue) -eq $Ver)) {
  Write-Host "TDLib $Ver уже собрана: $Out\tdjson.dll"
  exit 0
}

# cmake: из PATH или из Build Tools (компонент «C++ CMake tools»).
$cmake = (Get-Command cmake -ErrorAction SilentlyContinue).Source
if (-not $cmake) {
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  $vs = & $vswhere -latest -products * -property installationPath
  $c = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
  if (Test-Path $c) { $cmake = $c }
}
if (-not $cmake) { Write-Host "нет cmake (Build Tools: компонент C++ CMake tools)"; exit 1 }

# vcpkg — в профиль раннера, один раз; дальше только нужный тег.
# Своя папка задания (VCPKG_ROOT из release.yml), иначе — профиль.
$vcpkg = if ($env:VCPKG_ROOT) { $env:VCPKG_ROOT } else { Join-Path $env:USERPROFILE 'vcpkg' }
if (-not (Test-Path "$vcpkg\.git")) {
  git clone https://github.com/microsoft/vcpkg.git $vcpkg
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
git -C $vcpkg fetch --tags --quiet
git -C $vcpkg checkout --quiet $VcpkgTag
if ($LASTEXITCODE -ne 0) { Write-Host "нет тега vcpkg $VcpkgTag"; exit 1 }
# vcpkg.exe привязан к своему тегу: после смены тега старый бинарник не
# читает новые файлы инструментов («schema version 2 is not supported»).
$mark = "$vcpkg\.xfloat-vcpkg-tag"
$built = if (Test-Path $mark) { (Get-Content $mark -Raw).Trim() } else { '' }
if (-not (Test-Path "$vcpkg\vcpkg.exe") -or $built -ne $VcpkgTag) {
  & "$vcpkg\bootstrap-vcpkg.bat" -disableMetrics
  if ($LASTEXITCODE -ne 0) { Write-Host "bootstrap vcpkg не удался"; exit 1 }
  Set-Content -Path $mark -Value $VcpkgTag -Encoding ascii
}
& "$vcpkg\vcpkg.exe" install --disable-metrics gperf:x64-windows openssl:x64-windows zlib:x64-windows
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$W = Join-Path $env:TEMP ("tdlib-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $W | Out-Null
try {
  $tgz = Join-Path $W 'td.tar.gz'
  Invoke-WebRequest -UseBasicParsing $Url -OutFile $tgz
  $got = (Get-FileHash -Algorithm SHA256 $tgz).Hash.ToLower()
  if ($got -ne $Sha) { Write-Host "сумма архива TDLib не совпала: $got (ждали $Sha)"; exit 1 }
  tar -xzf $tgz -C $W
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  $src = Join-Path $W "td-$Ver"
  $bld = Join-Path $src 'build'
  New-Item -ItemType Directory -Force $bld | Out-Null
  # gperf — инструмент сборки, ищем его в vcpkg.
  $env:PATH = "$vcpkg\installed\x64-windows\tools\gperf;$env:PATH"
  & $cmake -S $src -B $bld -A x64 "-DCMAKE_TOOLCHAIN_FILE=$vcpkg\scripts\buildsystems\vcpkg.cmake" -DTD_ENABLE_LTO=OFF
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & $cmake --build $bld --target tdjson --config Release
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
  New-Item -ItemType Directory -Force $Out | Out-Null
  $rel = Join-Path $bld 'Release'
  Copy-Item "$rel\tdjson.dll" $Out
  # Соседи: vcpkg кладёт их рядом при сборке (applocal); если нет — из
  # установленных портов.
  # zlib у vcpkg звалась zlib1.dll, с 2026 года — z.dll (с ней tdjson.dll
  # и слинкован): берём ту, что есть.
  foreach ($set in @(@('libssl-3-x64.dll'), @('libcrypto-3-x64.dll'), @('z.dll', 'zlib1.dll'))) {
    $p = $null
    foreach ($d in $set) {
      foreach ($c in "$rel\$d", "$vcpkg\installed\x64-windows\bin\$d") {
        if (-not $p -and (Test-Path $c)) { $p = $c }
      }
    }
    if (-not $p) { Write-Host "нет $($set -join ' / ') — TDLib не загрузится"; exit 1 }
    Copy-Item $p $Out
  }
  Set-Content -Path "$Out\VERSION" -Value $Ver -NoNewline -Encoding ascii
  Get-ChildItem $Out | ForEach-Object { Write-Host ("  {0}  {1:N0} байт" -f $_.Name, $_.Length) }
  Write-Host "TDLib ${Ver}: $Out\tdjson.dll"
} finally {
  Remove-Item -Recurse -Force $W -ErrorAction SilentlyContinue
}
