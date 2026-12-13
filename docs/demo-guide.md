# Hướng dẫn demo

Demo chạy trên cơ sở dữ liệu riêng `lad_demo` và Redis db 3, không ảnh hưởng dữ liệu phát triển (`lad_db`). Dữ liệu demo là giả lập: 25
tài khoản `user001`-`user025`, mỗi tài khoản có 60 ngày lịch sử đăng nhập kết thúc vào hôm trước, được sinh lại giống hệt sau mỗi lần làm
sạch.

| Trang | Địa chỉ | Tài khoản |
|---|---|---|
| Quản trị (dashboard) | http://localhost:5173/admin/login | `admin_demo` / `Admin@Demo2026` |
| Web app mẫu (được giám sát) | http://localhost:5173/login | `user001` ... `user025` / `Demo@12345` |

Đây là tài khoản của dữ liệu demo cục bộ, không dùng cho bất kỳ môi trường triển khai thật nào.

## 1. Khởi động bằng tệp .bat

Thư mục gốc dự án có hai tệp:

| Tệp | Mở trang |
|---|---|
| `Mở trang khách hàng.bat` | Web app mẫu `http://localhost:5173/login` |
| `Mở trang quản trị.bat` | Dashboard `http://localhost:5173/admin/login` |

Nếu hệ thống đang chạy, tệp chỉ mở trình duyệt. Nếu chưa, tệp khởi động hệ thống giống `start.ps1` (1-3 phút, tự bật Docker và tự xử lý
lỗi socket cũ của Docker) rồi mở trang. Khi có lỗi, cửa sổ giữ lại thông báo, nhấn Enter để đóng. Có thể bấm hai tệp liền nhau: tệp bấm
sau chờ lần khởi động đang chạy hoàn tất rồi chỉ mở trang (khoá `demo\.starting`), không khởi động thêm bản thứ hai. Mã: `demo\open.ps1`.

## 2. Khởi động bằng PowerShell

Chạy từ PowerShell ở thư mục gốc dự án:

```powershell
powershell -ExecutionPolicy Bypass -File demo\start.ps1    # bật Docker → cơ sở dữ liệu → kiểm tra → backend + frontend → mở trình duyệt
powershell -ExecutionPolicy Bypass -File demo\reset.ps1    # làm sạch dữ liệu demo (xoá cảnh báo, khoá...) rồi khởi động lại
powershell -ExecutionPolicy Bypass -File demo\stop.ps1     # đóng backend + frontend (Docker vẫn chạy)
```

`start.ps1` bật Docker Desktop nếu đang tắt (kèm dời tệp socket cũ gây lỗi khởi động, mục 5), chạy `docker compose up -d`, dựng cơ sở dữ
liệu demo nếu chưa có, kiểm tra 15 điều kiện (cơ sở dữ liệu, Redis, 4 tệp mô hình, mô hình nạp được, GeoIP, danh sách Tor/VPN, cổng
trống...), mở backend và frontend trong hai cửa sổ "DEMO backend :8000" và "DEMO frontend :5173" (giữ hai cửa sổ này trong lúc demo) và
mở hai tab trình duyệt. `reset.ps1` đưa hệ thống về trạng thái sạch trong khoảng 1 phút.

Chạy các kịch bản tấn công trong cửa sổ PowerShell thứ ba:

```powershell
cd attack-sim
..\backend\venv\Scripts\python.exe demo_all.py            # 7 kịch bản, Enter để sang kịch bản tiếp
..\backend\venv\Scripts\python.exe demo_all.py --only 4   # chạy lại riêng một kịch bản
```

## 3. Chuẩn bị trước khi demo

- Hôm trước: chạy `start.ps1`, đi hết kịch bản ở mục 4, rồi `stop.ps1`.
- Khoảng 15 phút trước: chạy `reset.ps1`; mọi dòng kiểm tra phải đạt và dòng cuối là "Sẵn sàng demo.". Đăng nhập quản trị sẵn ở một tab,
  để tab web app mẫu bên cạnh, cửa sổ PowerShell thứ ba mở sẵn ở `attack-sim`.
- Không cần Internet, trừ bản đồ (tile OpenStreetMap); mất mạng thì bản đồ trống, các phần khác vẫn chạy.

## 4. Kịch bản demo (khoảng 12 phút)

| # | Thao tác | Điểm cần quan sát | Thời gian |
|---|---|---|---|
| 1 | Dashboard đã mở, trạng thái "Real-time", khoảng thời gian "1 giờ" | Hàng 6 thẻ số (lần thử thật, cho qua, cảnh báo, yêu cầu OTP, bị khoá, đang khoá; cập nhật sau mỗi lần thử, không tính lịch sử giả lập nạp sẵn); biểu đồ tự phóng trục thời gian vào đoạn có lần thử; biểu đồ mỗi lần thử một chấm, tô màu theo hành động trên nền 3 vùng ngưỡng 32/58/70 (rê chuột vào chấm để xem tài khoản, IP, lý do); bản đồ chấm vị trí (chỉ hiện khi đăng nhập từ IP công khai); log đăng nhập; cảnh báo | 1 phút |
| 2 | Tab web app: `user020` / `Demo@12345` | Đăng nhập thành công; dòng mới hiện ngay trong log (trình duyệt lạ với tài khoản nên có thể bị "Cảnh báo" với điểm thấp, vẫn cho qua) | 1 phút |
| 3 | Tab web app: `user020` sai mật khẩu 5 lần rồi nhập đúng | Không vào thẳng được mà chuyển sang màn hình OTP; nhập sai mã bị từ chối, nhập đúng mã thì vào được. Dashboard hiện cảnh báo "Dò mật khẩu... 5 lần sai/5 phút" kèm giải thích | 2 phút |
| 4 | `demo_all.py`, kịch bản 1-2 | Dò mật khẩu chỉ bị cảnh báo (người quên mật khẩu cũng có biểu hiện này); dò danh sách tài khoản thì IP bị khoá, bảng "Khoá tạm & chặn" hiện IP đó | 2 phút |
| 5 | Kịch bản 3-4 | Đoán trúng mật khẩu sau chuỗi sai bị yêu cầu OTP; di chuyển TP.HCM → Brisbane trong vài giây bị yêu cầu OTP (mật khẩu đúng), bản đồ vẽ đường nối | 2 phút |
| 6 | Kịch bản 5-7 | Tor bị khoá dù đúng mật khẩu (khi điểm vượt 70); script tự động bị chặn IP ngay (sai mật khẩu nên chặn nguồn, không khoá tài khoản bị thử); datacenter kèm thiết bị lạ bị yêu cầu OTP. Mở một cảnh báo: mục "Bằng chứng" liệt kê luật và hai mô hình học máy với tỉ lệ đóng góp | 2 phút |
| 7 | Bấm "Mở khoá" một mục; bấm "Đúng" / "Báo nhầm" trên một cảnh báo | Quản trị viên có quyền quyết định cuối; phản hồi được ghi lại để điều chỉnh ngưỡng riêng từng tài khoản | 1 phút |
| 8 | Trang Chiến dịch, trang Luật, bấm một chấm trên biểu đồ (hoặc tên tài khoản) | Cảnh báo được gom theo IP; bật/tắt và chỉnh ngưỡng luật không cần sửa mã; hồ sơ rủi ro từng tài khoản với biểu đồ điểm các lần đăng nhập (lịch sử màu xám ở đáy, lần bất thường nằm ở vùng màu) | 1 phút |

Khi người dùng nhập đúng mật khẩu, hệ thống tối đa chỉ yêu cầu OTP, kể cả khi điểm vượt ngưỡng khoá, vì người đó có thể chính là chủ tài
khoản. Khoá khi mật khẩu đúng chỉ áp dụng với bằng chứng mạnh: đoán OTP liên tục, nguồn trong danh sách chặn, Tor. Ngược lại, lần thử sai
mật khẩu có điểm ở mức xác thực thêm (nhồi thông tin, dò danh sách tài khoản) không có OTP để hỏi, nên hệ thống khoá IP nguồn chứ không
khoá tài khoản đang bị thử. Chính sách đầy đủ: [`architecture.md`](architecture.md) mục 4.

Demo cổng quản trị tự bảo vệ: đăng xuất, nhập sai mật khẩu quản trị 5 lần, hệ thống báo "tạm khoá, thử lại sau khoảng 15 phút"; bảng
"Đăng nhập quản trị gần đây" ghi lại từng lần. Nên làm ở cuối buổi (hoặc chạy `reset.ps1` sau đó) vì chính máy demo sẽ bị khoá cổng quản
trị trong 15 phút.

## 5. Sự cố thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Docker Desktop không khởi động, log có "The file cannot be accessed by the system" (sau khi tắt máy đột ngột) | Thoát hẳn Docker Desktop (khay hệ thống → Quit) rồi chạy lại `start.ps1`; script dời thư mục socket cũ (`%LOCALAPPDATA%\Docker\run`, `%LOCALAPPDATA%\docker-secrets-engine`) khi Docker đang tắt rồi bật lại |
| `start.ps1` báo cổng 8000 hoặc 5173 đang bận | Một backend hoặc frontend khác đang chạy (cửa sổ uvicorn hoặc `npm run dev` cũ): đóng nó, hoặc chạy `stop.ps1` nếu là phiên demo cũ |
| Dòng kiểm tra "mô hình hybrid_cp2 nạp được" báo lỗi | Thiếu tệp trong `backend/ml/artifacts/` hoặc mã đặc trưng đã đổi sau khi huấn luyện. Hệ thống vẫn chạy bằng luật nhưng số đo khác báo cáo; chép lại thư mục `backend/ml/artifacts` từ máy đã huấn luyện |
| Đăng nhập web app từ chính máy demo bị 423 | Một kịch bản đã khoá tài khoản đó: mở khoá ở bảng "Khoá tạm & chặn", hoặc chạy `reset.ps1` |
| Kịch bản không ra cảnh báo mới | Tài khoản đang có sự cố mở nên lần thử mới được gộp vào cảnh báo cũ (một sự cố = một cảnh báo); chạy `reset.ps1` rồi chạy lại |
| Dashboard tự quay về trang đăng nhập quản trị | Token hết hạn (60 phút), đăng nhập lại |
