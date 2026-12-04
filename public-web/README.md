# DATN User Web

Web đăng nhập dành cho người dùng của đồ án "Hệ thống phát hiện đăng nhập bất thường", triển khai trên Cloudflare Pages.

Repository này chỉ chứa trang đăng nhập và bước xác thực OTP. Backend FastAPI, cơ sở dữ liệu và dashboard quản trị nằm ở repository
mã nguồn chính và chạy trên máy cá nhân; web này gọi backend qua Cloudflare Tunnel và một proxy chỉ cho phép hai API:
`POST /login` và `POST /login/verify-otp`.

## Cấu trúc

```
public/            favicon, _headers (header bảo mật của Cloudflare Pages)
src/main.jsx       điểm vào React
src/App.jsx        định tuyến: /login, mọi đường dẫn khác chuyển về /login
src/pages/         trang đăng nhập + OTP
src/services/      axios client (VITE_API_BASE_URL), hàm xử lý chuỗi
```

## Chạy local

Yêu cầu Node.js 22. Backend và proxy công khai phải đang chạy trên máy (xem repository mã nguồn chính:
`deployment\start.ps1`, rồi `deployment\public.ps1 start -NoTunnel`).

```powershell
npm ci
npm run dev          # http://localhost:5174, mặc định gọi API ở http://127.0.0.1:8080
```

## Build

```powershell
Copy-Item .env.example .env      # đặt VITE_API_BASE_URL
npm run build                    # kết quả ở dist/
npm run preview                  # http://localhost:4173
npm run lint
```

`VITE_API_BASE_URL` được nhúng vào JavaScript công khai lúc build: chỉ đặt URL của API, không đặt bí mật.

## Triển khai Cloudflare Pages

| Mục | Giá trị |
|---|---|
| Framework preset | React (Vite) |
| Production branch | `main` |
| Root directory | `/` |
| Build command | `npm run build` |
| Build output directory | `dist` |
| Environment variable | `VITE_API_BASE_URL` = URL Cloudflare Tunnel, ví dụ `https://abc-def.trycloudflare.com` |

Khi URL Quick Tunnel thay đổi: sửa `VITE_API_BASE_URL` trong Settings -> Variables and Secrets rồi Retry deployment.
Hướng dẫn đầy đủ: `docs/TRIEN_KHAI_CLOUDFLARE.md` trong repository mã nguồn chính.
