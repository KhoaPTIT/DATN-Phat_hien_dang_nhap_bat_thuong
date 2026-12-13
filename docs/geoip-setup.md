# Cài đặt GeoLite2

Hệ thống dùng hai cơ sở dữ liệu MaxMind GeoLite2: GeoLite2-City (quốc gia, thành phố, toạ độ) và GeoLite2-ASN (nhà mạng/hạ tầng của IP).
Các tệp `.mmdb` không có trong repo vì giấy phép GeoLite2 không cho phân phối lại (đã nằm trong `.gitignore`); mỗi máy tự tải theo hướng
dẫn dưới đây.

Khi chưa có tệp `.mmdb`, `backend/app/detection/geoip.py` chạy ở chế độ mock: hệ thống vẫn hoạt động nhưng tra cứu GeoIP luôn trả `None`,
trừ vài IP mẫu viết sẵn trong mã, nên các luật dựa trên vị trí và nhà mạng không hoạt động. Thiếu GeoLite2-ASN thì `lookup_asn()` trả
`None` (không lỗi). Việc huấn luyện trên dữ liệu RBA không cần GeoLite2-ASN vì RBA đã có sẵn cột ASN; chỉ luồng đăng nhập thật cần.

## 1. Lấy license key

1. Đăng ký tài khoản miễn phí tại `https://www.maxmind.com/en/geolite2/signup`.
2. Đăng nhập, vào My License Keys, chọn Generate new license key.
3. Thêm vào `.env` ở thư mục gốc repo (không commit): `MAXMIND_ACCOUNT_ID=...` và `MAXMIND_LICENSE_KEY=...`.

## 2. Tải cơ sở dữ liệu

Các lệnh dưới dùng endpoint `geoip_download`, chỉ cần license key qua tham số truy vấn. Endpoint mới
(`download.maxmind.com/geoip/databases/...`) yêu cầu Basic Auth `account_id:license_key`; tuỳ loại key tạo trên MaxMind mà endpoint nào
dùng được, và khi thử nghiệm endpoint mới đã từ chối key kiểu cũ.

```bash
cd <thư mục gốc repo>
set -a && source .env && set +a
curl -sS -L "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz" -o /tmp/GeoLite2-City.tar.gz
tar -xzf /tmp/GeoLite2-City.tar.gz -C /tmp
cp /tmp/GeoLite2-City_*/GeoLite2-City.mmdb backend/geoip/GeoLite2-City.mmdb
rm -rf /tmp/GeoLite2-City*
```

GeoLite2-ASN tải tương tự, đổi `edition_id`:

```bash
curl -sS -L "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-ASN&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz" -o /tmp/GeoLite2-ASN.tar.gz
tar -xzf /tmp/GeoLite2-ASN.tar.gz -C /tmp
cp /tmp/GeoLite2-ASN_*/GeoLite2-ASN.mmdb backend/geoip/GeoLite2-ASN.mmdb
rm -rf /tmp/GeoLite2-ASN*
```

Có thể tải thủ công trên trang MaxMind (Download Files) rồi chép hai tệp `.mmdb` vào `backend/geoip/`. Đường dẫn cấu hình bằng
`GEOIP_DB_PATH` (mặc định `./geoip/GeoLite2-City.mmdb`) và `GEOIP_ASN_DB_PATH` (mặc định `./geoip/GeoLite2-ASN.mmdb`), tính từ thư mục
`backend`.

Không cần sửa mã: `geoip.py` tự phát hiện tệp và chuyển sang dữ liệu thật ở lần gọi tiếp theo; nên khởi động lại backend cho chắc chắn.

## 3. Kiểm tra

```bash
cd backend
venv\Scripts\python.exe -c "from app.detection.geoip import lookup_ip; print(lookup_ip('8.8.8.8'))"
venv\Scripts\python.exe -m ml.check_env
```

Với dữ liệu thật, `lookup_ip('8.8.8.8')` trả `GeoResult(country='US', city=None, latitude=37.751, longitude=-97.822)`, khác giá trị mock
(`Mountain View`); `lookup_asn('8.8.8.8')` trả `AsnResult(asn=15169, organization='Google LLC')`. Một số IP (ví dụ `1.1.1.1`) trả về toàn
trường `None` dù tra cứu thành công, vì GeoLite2 bản miễn phí không có dữ liệu cho mọi IP; đây là hành vi bình thường.
