# Thư mục GeoLite2 (tải riêng)

Đặt hai tệp sau vào thư mục này:

| Tệp | Dùng cho | Biến cấu hình |
|---|---|---|
| `GeoLite2-City.mmdb` | Quốc gia, thành phố, toạ độ của IP (luật di chuyển bất khả thi, quốc gia lạ, bản đồ dashboard) | `GEOIP_DB_PATH` |
| `GeoLite2-ASN.mmdb` | Nhà mạng / ASN của IP (luật ASN lạ, hạ tầng tấn công) | `GEOIP_ASN_DB_PATH` |

Các tệp này **không có trong repo** vì giấy phép GeoLite2 (MaxMind GeoLite2 End User License Agreement) không cho phép đăng lại
công khai. Mỗi người tự tạo tài khoản miễn phí và tải theo [`docs/geoip-setup.md`](../../docs/geoip-setup.md):

1. Đăng ký tại https://www.maxmind.com/en/geolite2/signup
2. Đăng nhập → **Download Files** → tải **GeoLite2 City** và **GeoLite2 ASN** (định dạng `.mmdb`, gói `.tar.gz`).
3. Giải nén, chép `GeoLite2-City.mmdb` và `GeoLite2-ASN.mmdb` vào thư mục này.

Thiếu tệp, backend vẫn chạy (`app/detection/geoip.py` chuyển sang chế độ mock, chỉ tra được vài IP mẫu), nhưng các luật dựa trên vị
trí / nhà mạng không hoạt động, `scripts.demo check` báo ✗ (nên `demo\start.ps1` dừng lại) và một số test trong `backend/tests`
cần dữ liệu GeoIP thật sẽ thất bại.
