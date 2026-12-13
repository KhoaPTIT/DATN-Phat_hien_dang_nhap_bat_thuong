# Trang đăng nhập công khai (public-web)

Trang đăng nhập dành cho người dùng của web app mẫu, triển khai trên Cloudflare Pages. Chỉ gồm form đăng nhập và bước xác thực
OTP (nhập mã, gửi lại mã). Backend, cơ sở dữ liệu và dashboard quản trị chạy trên máy chủ riêng; trang này gọi backend qua
Cloudflare Tunnel và proxy `backend/public_gateway`, nơi chỉ cho phép `POST /login`, `POST /login/verify-otp`,
`POST /login/resend-otp`, `POST /login/session` và `POST /logout`.

## Cấu trúc

```
public/                 favicon, _headers (header bảo mật của Cloudflare Pages)
functions/api/[[path]].js   Pages Function: chuyển tiếp /api/* tới địa chỉ tunnel lưu trong KV
src/main.jsx            điểm vào React
src/App.jsx             định tuyến: /login, mọi đường dẫn khác chuyển về /login
src/pages/              trang đăng nhập và bước OTP
src/services/           axios client, hàm xử lý chuỗi
wrangler.toml           cấu hình Pages (tên project, KV binding DATN_TUNNEL)
```

## Chạy local

Cần Node.js 20 trở lên. Backend và proxy công khai phải đang chạy (ở thư mục gốc: `demo\start.ps1`, rồi
`deployment\public.ps1 start -NoTunnel`).

```powershell
npm ci
npm run dev          # http://localhost:5174, gọi API ở http://127.0.0.1:8080 khi chưa đặt VITE_API_BASE_URL
npm run lint
npm run build        # kết quả ở dist/
```

## Địa chỉ API

`src/services/api.js` chọn địa chỉ API theo thứ tự:

1. `VITE_API_BASE_URL` nếu đặt lúc build (tạo `.env` từ `.env.example`). Biến này được nhúng vào JavaScript công khai, chỉ đặt URL,
   không đặt bí mật.
2. Khi chạy `npm run dev`: `http://127.0.0.1:8080` (proxy công khai chạy local).
3. Bản build không đặt biến: `/api` cùng nguồn, do Pages Function trong `functions/` chuyển tiếp.

## Triển khai Cloudflare Pages

**Cách 1, build kèm URL tunnel:** `deployment\public.ps1 start -DeployPages` mở Quick Tunnel, build với
`VITE_API_BASE_URL` là URL tunnel mới rồi deploy bằng Wrangler. URL Quick Tunnel đổi mỗi lần chạy nên phải deploy lại.

**Cách 2, qua Pages Function:** build không đặt `VITE_API_BASE_URL`; trang gọi `/api/*` và `functions/api/[[path]].js` chuyển tiếp
tới URL tunnel đọc từ KV (`DATN_TUNNEL`, khoá `backend_url`). Cần cấu hình trên Cloudflare:

| Mục | Giá trị |
|---|---|
| KV namespace binding | `DATN_TUNNEL` (id đặt trong `wrangler.toml`), khoá `backend_url` = URL `https://<tên>.trycloudflare.com` |
| Secret | `DATN_GATEWAY_SECRET`, gửi kèm header `X-DATN-Gateway-Secret` |
| Build command / output | `npm run build` / `dist` |

Function chỉ nhận `POST` tới năm đường dẫn đăng nhập và phiên người dùng, kiểm tra `Origin`, giới hạn thân request 4 KB và gửi IP người dùng qua
`X-DATN-Client-IP`. Khi dùng cách này, phía máy chủ cần kiểm tra `X-DATN-Gateway-Secret` và lấy IP từ `X-DATN-Client-IP`;
`backend/public_gateway` trong mã nguồn hiện chỉ dùng `CF-Connecting-IP`.
