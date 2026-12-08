# setup_deps.ps1 — Downloads official signed Windows binaries into .\bin\
# 1. Wintun    (https://www.wintun.net/)            -> bin\wintun.dll
# 2. WinDivert (https://reqrypt.org/windivert.html) -> bin\WinDivert.dll + bin\WinDivert64.sys
# 3. NSSM      (https://nssm.cc/)                   -> bin\nssm.exe

$ErrorActionPreference = "Stop"
$BinDir = Join-Path $PSScriptRoot "bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$Tmp = Join-Path $env:TEMP "sgr_cpp_deps"
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null

Write-Host "[1/3] Fetching official Wintun (0.14.1)..." -ForegroundColor Cyan
$WZip = Join-Path $Tmp "wintun.zip"
Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $WZip
Expand-Archive -Path $WZip -DestinationPath (Join-Path $Tmp "wintun") -Force
Copy-Item (Join-Path $Tmp "wintun\wintun\bin\amd64\wintun.dll") (Join-Path $BinDir "wintun.dll") -Force
Write-Host "  -> Saved bin\wintun.dll" -ForegroundColor Green

Write-Host "[2/3] Fetching official WinDivert (2.2.2)..." -ForegroundColor Cyan
$DZip = Join-Path $Tmp "windivert.zip"
Invoke-WebRequest -Uri "https://github.com/basil00/WinDivert/releases/download/v2.2.2-A/WinDivert-2.2.2-A.zip" -OutFile $DZip
Expand-Archive -Path $DZip -DestinationPath (Join-Path $Tmp "windivert") -Force
$X64 = Get-ChildItem (Join-Path $Tmp "windivert") -Recurse -Directory -Filter "x64" | Select-Object -First 1
Copy-Item (Join-Path $X64.FullName "WinDivert.dll") (Join-Path $BinDir "WinDivert.dll") -Force
Copy-Item (Join-Path $X64.FullName "WinDivert64.sys") (Join-Path $BinDir "WinDivert64.sys") -Force
Write-Host "  -> Saved bin\WinDivert.dll & bin\WinDivert64.sys" -ForegroundColor Green

Write-Host "[3/3] Fetching official NSSM (2.24)..." -ForegroundColor Cyan
$NZip = Join-Path $Tmp "nssm.zip"
Invoke-WebRequest -Uri "https://nssm.cc/release/nssm-2.24.zip" -OutFile $NZip
Expand-Archive -Path $NZip -DestinationPath (Join-Path $Tmp "nssm") -Force
Copy-Item (Join-Path $Tmp "nssm\nssm-2.24\win64\nssm.exe") (Join-Path $BinDir "nssm.exe") -Force
Write-Host "  -> Saved bin\nssm.exe" -ForegroundColor Green

Write-Host "`nAll done! Run SingGreenRouter.exe directly." -ForegroundColor Yellow
