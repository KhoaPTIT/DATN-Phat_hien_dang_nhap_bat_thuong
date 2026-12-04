# Mở trang khách (web app mẫu) hoặc trang quản trị bằng một cú bấm đúp — gọi từ "Mở trang khách hàng.bat" / "Mở trang quản trị.bat"
# ở thư mục gốc (hoặc lối tắt cùng tên trên Desktop). Hệ thống đang chạy thì chỉ mở trình duyệt; chưa chạy thì khởi động như demo\start.ps1 (1–3 phút) rồi mở.

param([Parameter(Mandatory = $true)][ValidateSet("login", "admin")][string]$Page)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Url = if ($Page -eq "admin") { "http://localhost:5173/admin/login" } else { "http://localhost:5173/login" }

function Test-Up($u) {
    try { Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 3 | Out-Null; return $true } catch { return $false }
}

if ((Test-Up "http://127.0.0.1:8000/health") -and (Test-Up "http://localhost:5173")) {
    Start-Process $Url
    exit 0
}

# Bấm đúp cả hai tệp liền nhau: tệp đến sau chờ lần khởi động đang chạy xong rồi chỉ mở trang, không khởi động thêm bản thứ hai.
$Lock = Join-Path $PSScriptRoot ".starting"
if ((Test-Path $Lock) -and ((Get-Date) - (Get-Item $Lock).LastWriteTime).TotalMinutes -gt 10) { Remove-Item $Lock -Force }
try { [System.IO.File]::Open($Lock, "CreateNew", "Write").Close() }
catch {
    Write-Host "Hệ thống đang được khởi động ở cửa sổ khác — chờ xong sẽ tự mở trang..." -ForegroundColor Yellow
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Up "http://127.0.0.1:8000/health") -and (Test-Up "http://localhost:5173")) { Start-Process $Url; exit 0 }
        if (-not (Test-Path $Lock)) { break }   # lần khởi động kia đã kết thúc (thành công hoặc lỗi)
        Start-Sleep -Seconds 3
    }
    if ((Test-Up "http://127.0.0.1:8000/health") -and (Test-Up "http://localhost:5173")) { Start-Process $Url; exit 0 }
    Read-Host "`nLần khởi động ở cửa sổ kia không thành công — xem thông báo ở cửa sổ đó. Nhấn Enter để đóng" | Out-Null
    exit 1
}

Write-Host "Hệ thống chưa chạy — đang khởi động (1–3 phút). Đừng đóng 2 cửa sổ 'DEMO backend' / 'DEMO frontend' sẽ mở ra." -ForegroundColor Yellow
if (Test-Path (Join-Path $PSScriptRoot ".pids")) { & (Join-Path $PSScriptRoot "stop.ps1") }   # lần chạy trước bị đóng ngang
& (Join-Path $PSScriptRoot "start.ps1") -Open $Page -LockHeld
$code = $LASTEXITCODE
Remove-Item $Lock -Force -ErrorAction SilentlyContinue
if ($code -ne 0) { Read-Host "`nCó lỗi — đọc thông báo phía trên (docs\demo-guide.md mục Sự cố). Nhấn Enter để đóng" | Out-Null }
exit $code
