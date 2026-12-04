# Frontend

Giao diện React (Vite) của hệ thống phát hiện đăng nhập bất thường, gồm hai phần:

- **Web app mẫu** (`/login`): trang đăng nhập của khách hàng, là hệ thống được giám sát.
- **Khu quản trị** (`/admin/login`, `/dashboard`...): dashboard giám sát, chiến dịch tấn công, cấu hình luật, hồ sơ rủi ro người dùng.

## Chạy

```
npm install
npm run dev      # http://localhost:5173
npm run build    # bản build vào dist/
npm run lint     # kiểm tra lỗi bằng oxlint
```

Địa chỉ backend lấy từ `VITE_API_BASE_URL` trong file `.env` ở thư mục gốc dự án. Hướng dẫn cài đặt đầy đủ:
[`docs/getting-started.md`](../docs/getting-started.md).

## Thư mục

| Thư mục | Nội dung |
|---|---|
| `src/pages/` | Các trang (đăng nhập, dashboard, chiến dịch, luật, mô hình, hồ sơ người dùng) |
| `src/components/` | Các khung của dashboard (thẻ số, biểu đồ, bản đồ, log, cảnh báo, khoá tạm...) |
| `src/services/` | Gọi API (axios), lưu token quản trị, WebSocket cảnh báo, hàm dùng chung |
