# Mở trang đăng nhập người dùng ra Internet: proxy giới hạn API (backend\public_gateway, cổng 8080) + Cloudflare Tunnel (+ deploy Pages).
# Cần chạy demo\start.ps1 trước (backend :8000 trên DB lad_demo). Cấu hình: deployment\public.env (xem public.env.example).
#   powershell -ExecutionPolicy Bypass -File deployment\public.ps1 start -DeployPages   # proxy + Quick Tunnel + deploy lại Pages với URL mới
#   powershell -ExecutionPolicy Bypass -File deployment\public.ps1 start -NoTunnel      # chỉ proxy, thử local (public-web: npm run dev)
#   powershell -ExecutionPolicy Bypass -File deployment\public.ps1 stop
#   powershell -ExecutionPolicy Bypass -File deployment\public.ps1 status
# Chỉ proxy ra tunnel; backend, PostgreSQL, Redis và dashboard quản trị chỉ nghe trên 127.0.0.1/localhost.
param(
    [ValidateSet("start", "stop", "status")][string]$Action = "start",
    [switch]$NoTunnel,
    [switch]$DeployPages,
    [switch]$Yes
)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$PublicWeb = Join-Path $Root "public-web"
$Py = Join-Path $Backend "venv\Scripts\python.exe"
$PidFile = Join-Path $PSScriptRoot ".pids_public"
$UrlFile = Join-Path $PSScriptRoot ".tunnel_url"
$LogDir = Join-Path $PSScriptRoot "logs"
$Wrangler = "wrangler@4.170.0"

function Fail($text) { Write-Host "`nLỖI: $text" -ForegroundColor Red; exit 1 }

function Read-PublicEnv {
    $cfg = @{ PAGES_ORIGIN = ""; PAGES_PROJECT = "datn-login"; GATEWAY_PORT = "8080"; GATEWAY_DEMO_OTP_USERS = ""; TUNNEL_NAME = ""; PUBLIC_API_URL = ""; CLOUDFLARED = "" }
    $file = Join-Path $PSScriptRoot "public.env"
    if (-not (Test-Path $file)) { $file = Join-Path $PSScriptRoot "public.env.example" }
    foreach ($line in Get-Content $file -Encoding UTF8) {
        if ($line -match "^\s*([A-Z_]+)\s*=\s*(.*?)\s*$" -and -not $line.TrimStart().StartsWith("#")) { $cfg[$Matches[1]] = $Matches[2] }
    }
    return $cfg
}

function Get-Code($url) {
    try { return [int](Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 5).StatusCode }
    catch { if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode } else { return 0 } }
}

function Stop-Public {
    if (-not (Test-Path $PidFile)) { Write-Host "Proxy công khai/Tunnel không chạy."; return }
    foreach ($id in Get-Content $PidFile) {
        if ($id -match "^\d+$") { taskkill /T /F /PID $id 2>$null | Out-Null; Write-Host "đã dừng tiến trình $id" }
    }
    Remove-Item $PidFile
    if (Test-Path $UrlFile) { Remove-Item $UrlFile }
    Write-Host "Đã dừng proxy công khai và Tunnel. Trang Pages vẫn còn nhưng không gọi được API cho tới lần start sau."
}

function Show-Status {
    $cfg = Read-PublicEnv
    $port = $cfg.GATEWAY_PORT
    $rows = @(
        @("Backend (local)", "http://127.0.0.1:8000/health", 200),
        @("Dashboard (local)", "http://localhost:5173/admin/login", 200),
        @("Proxy: /docs bị chặn", "http://127.0.0.1:$port/docs", 404)
    )
    foreach ($r in $rows) {
        $code = Get-Code $r[1]
        $ok = $code -eq $r[2]
        Write-Host ("{0} {1,-24} {2} -> {3}" -f $(if ($ok) { "[OK]" } else { "[--]" }), $r[0], $r[1], $code) -ForegroundColor $(if ($ok) { "Green" } else { "Yellow" })
    }
    $url = if (Test-Path $UrlFile) { (Get-Content $UrlFile -Raw).Trim() } else { "" }
    $t = Get-Process cloudflared -ErrorAction SilentlyContinue
    Write-Host ("{0} {1,-24} {2}" -f $(if ($t -and $url) { "[OK]" } else { "[--]" }), "Cloudflare Tunnel", $(if ($url) { $url } else { "không chạy" }))
    if ($url) { Write-Host ("     {0,-24} {1}/docs -> {2} (phải 404)" -f "Tunnel chặn API khác", $url, (Get-Code "$url/docs")) }
    Write-Host ("     {0,-24} {1}/login" -f "Trang công khai", $cfg.PAGES_ORIGIN)
}

if ($Action -eq "stop") { Stop-Public; exit 0 }
if ($Action -eq "status") { Show-Status; exit 0 }

# ---------------------------------------------------------------------------------------------------------- start
if (Test-Path $PidFile) { Fail "Proxy công khai có vẻ đang chạy (có deployment\.pids_public). Chạy: deployment\public.ps1 stop" }
if (-not (Test-Path $Py)) { Fail "Không thấy $Py - cần venv của backend." }
if ((Get-Code "http://127.0.0.1:8000/health") -ne 200) { Fail "Backend chưa chạy ở 127.0.0.1:8000 - chạy demo\start.ps1 trước." }

$cfg = Read-PublicEnv
$port = $cfg.GATEWAY_PORT
$origins = @("http://localhost:5174", "http://localhost:4173")  # public-web chạy thử trên máy này
if ($cfg.PAGES_ORIGIN) {
    $pages = $cfg.PAGES_ORIGIN.TrimEnd("/")
    $origins = @($pages, ($pages -replace "^https://", "https://*.")) + $origins  # thêm bản preview của Pages
}

$tunnelMode = "none"
if (-not $NoTunnel) {
    $tunnelMode = if ($cfg.TUNNEL_NAME) { "named" } else { "quick" }
    $cloudflared = if ($cfg.CLOUDFLARED) { $cfg.CLOUDFLARED } else { (Get-Command cloudflared -ErrorAction SilentlyContinue).Source }
    if (-not $cloudflared -or -not (Test-Path $cloudflared)) { Fail "Không tìm thấy cloudflared (đặt CLOUDFLARED trong public.env)." }
    if (-not $Yes) {
        $answer = Read-Host "Mở proxy API (chỉ POST /login, /login/verify-otp) ra Internet qua Cloudflare Tunnel? (y/N)"
        if ($answer -notin "y", "Y") { Write-Host "Đã huỷ. Có thể chạy với -NoTunnel để thử local."; exit 0 }
    }
}

New-Item -ItemType Directory -Force $LogDir | Out-Null
$gatewayCmd = "`$Host.UI.RawUI.WindowTitle='LAD public gateway :$port'; `$env:GATEWAY_BACKEND_URL='http://127.0.0.1:8000'; " +
    "`$env:GATEWAY_ALLOWED_ORIGINS='$($origins -join ",")'; `$env:GATEWAY_DEMO_OTP_USERS='$($cfg.GATEWAY_DEMO_OTP_USERS)'; `$env:PYTHONIOENCODING='utf-8'; " +
    "& '$Py' -m uvicorn public_gateway.app:app --host 127.0.0.1 --port $port --no-proxy-headers --no-server-header"
$g = Start-Process powershell -PassThru -WorkingDirectory $Backend -ArgumentList "-NoExit", "-Command", $gatewayCmd
$pids = @($g.Id)
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Code "http://127.0.0.1:$port/docs") -ne 404) {
    if ((Get-Date) -gt $deadline) { $pids | Set-Content $PidFile; Stop-Public; Fail "Proxy công khai không lên sau 30 giây." }
    Start-Sleep -Seconds 1
}
Write-Host "Proxy công khai: http://127.0.0.1:$port (chỉ chuyển tiếp POST /login, POST /login/verify-otp)"

$apiUrl = ""
if ($tunnelMode -ne "none") {
    $log = Join-Path $LogDir "cloudflared.log"
    if (Test-Path $log) { Remove-Item $log }
    if ($tunnelMode -eq "quick") {
        $tunnelArgs = @("tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:$port")
    } else {
        $tunnelArgs = @("tunnel", "--no-autoupdate", "run", "--url", "http://127.0.0.1:$port", $cfg.TUNNEL_NAME)
    }
    $t = Start-Process $cloudflared -ArgumentList $tunnelArgs -PassThru -WindowStyle Hidden -RedirectStandardError $log -RedirectStandardOutput "$log.out"
    $pids += $t.Id
    if ($tunnelMode -eq "quick") {
        $deadline = (Get-Date).AddSeconds(60)
        while (-not $apiUrl -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 2
            $hit = Select-String -Path $log -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($hit) { $apiUrl = $hit.Matches[0].Value }
        }
        if (-not $apiUrl) { $pids | Set-Content $PidFile; Stop-Public; Fail "Không lấy được địa chỉ Quick Tunnel sau 60 giây - xem $log." }
        # Chờ DNS của tunnel mới hoạt động (thường 5-30 giây)
        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-Code "$apiUrl/docs") -ne 404 -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
    } else {
        $apiUrl = $cfg.PUBLIC_API_URL
    }
}
$pids | Set-Content $PidFile -Encoding ascii
if ($apiUrl) { $apiUrl | Set-Content $UrlFile -Encoding ascii }

if ($DeployPages) {
    if (-not $apiUrl) { Fail "-DeployPages cần tunnel (bỏ -NoTunnel)." }
    Write-Host "Build trang công khai với VITE_API_BASE_URL=$apiUrl rồi deploy Pages project $($cfg.PAGES_PROJECT)..."
    Push-Location $PublicWeb
    if (-not (Test-Path "node_modules")) { npm ci | Out-Null }
    $env:VITE_API_BASE_URL = $apiUrl
    npm run build | Out-Null
    $buildOk = ($LASTEXITCODE -eq 0)
    Remove-Item Env:\VITE_API_BASE_URL
    if (-not $buildOk) { Pop-Location; Fail "Build public-web lỗi." }
    npx --yes $Wrangler pages deploy dist --project-name $cfg.PAGES_PROJECT --branch main --commit-dirty=true 2>&1 | Select-String "Deployment complete|https://|ERROR"
    $deployOk = ($LASTEXITCODE -eq 0)
    Pop-Location
    if (-not $deployOk) { Fail "Deploy Pages lỗi (xem ROLLBACK_GUIDE.md). Proxy và tunnel vẫn chạy." }
}

Write-Host ""
Write-Host "PROXY CÔNG KHAI ĐANG CHẠY" -ForegroundColor Green
Write-Host "  Web người dùng   : $($cfg.PAGES_ORIGIN)/login"
Write-Host "  Quản trị (local) : http://localhost:5173/admin/login"
Write-Host "  API qua Tunnel   : $(if ($apiUrl) { $apiUrl } else { '(không mở Tunnel)' })"
if ($tunnelMode -eq "quick" -and -not $DeployPages) {
    Write-Host "  Quick Tunnel mới: chạy lại với -DeployPages để trang Pages trỏ tới URL này." -ForegroundColor Yellow
}
Write-Host "  Dừng: deployment\public.ps1 stop"
