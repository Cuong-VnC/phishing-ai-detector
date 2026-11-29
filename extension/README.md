# ScamShield-AI — Extension cho Chrome

Extension tự động kiểm tra mọi trang web bạn mở bằng cùng mô hình AI với
website ScamShield-AI — **không cần bấm kiểm tra**. Mở link lừa đảo là có
cảnh báo ngay trên trang.

## Cài đặt

**Cách 1 — Tải từ website (khuyên dùng):** mở website ScamShield-AI, bấm
nút **"Tải extension"** ở trang chính để tải file `scamshield-extension.zip`,
giải nén, rồi làm theo cách 2 từ bước 2.

**Cách 2 — Cài từ mã nguồn:**

1. Mở Chrome, vào `chrome://extensions`.
2. Bật **Developer mode** (góc trên bên phải).
3. Bấm **Load unpacked** và chọn thư mục `extension/` trong repo này.

Để cập nhật sau khi có bản mới: tải zip mới, giải nén đè lên thư mục cũ,
rồi bấm nút **Reload** (↻) của extension ở `chrome://extensions`.

## Cách hoạt động

- **Kiểm tra chủ động:** mỗi khi bạn mở xong một trang web, extension tự
  gửi URL đó tới API (`POST /predict`) để kiểm tra. Bạn không cần mở
  extension hay bấm gì cả.
- **Badge trên icon:** ✓ xanh lá = An toàn, ! vàng = Nghi ngờ, ! đỏ =
  Nguy hiểm, ✕ xám = Tên miền không tồn tại, ? xám = chưa kiểm tra được
  (lỗi mạng / máy chủ chậm — **không bao giờ hiện An toàn khi lỗi**).
- **Banner cảnh báo:** trang Nguy hiểm (đỏ) hoặc Nghi ngờ (vàng) sẽ hiện
  thanh cảnh báo ở đầu trang, kèm link "Xem chi tiết" mở đầy đủ kết quả
  trên website. Bấm ✕ để đóng (không hiện lại cho link đó trong phiên này).
- **Thông báo:** trang Nguy hiểm còn hiện thông báo hệ thống của Chrome.
- **Popup:** bấm icon extension để xem kết quả của tab hiện tại (mức độ
  rủi ro %, lý do chính, nguồn kết luận), nút **Kiểm tra lại** để kiểm tra
  lại bỏ qua cache, và link **Xem đầy đủ trên website**.
- **Cache:** kết quả mỗi URL được lưu 24 giờ — mở lại link đã kiểm tra thì
  hiện ngay, không gọi API lại.
- **Bỏ qua:** trang nội bộ của trình duyệt (`chrome://`…), trang
  extension, và chính website ScamShield-AI không được kiểm tra.
- **Máy chủ miễn phí:** API chạy trên Render free tier nên lần gọi đầu sau
  một lúc không dùng có thể mất tới 90 giây (máy chủ đang khởi động lại).
  Trong lúc chờ, badge hiện "…" màu xám.

Kết luận của extension dùng **cùng logic** với website
(`verdictClassOf()` copy y nguyên từ `frontend/script.js`), nên cùng một
URL thì extension và website cho cùng một kết luận.

## Quyền extension xin (và vì sao)

| Quyền | Dùng để làm gì |
| --- | --- |
| `tabs` | Đọc URL của tab hiện tại để kiểm tra và hiển thị trong popup. |
| `storage` | Lưu cache kết quả 24h và kết quả từng tab (chỉ trên máy bạn). |
| `notifications` | Hiện cảnh báo khi mở trang Nguy hiểm. |
| `scripting` | (Dự phòng cho các thao tác với tab sau này; hiện chưa dùng gọi trực tiếp.) |
| `webNavigation` | Nhận biết khi bạn chuyển sang trang mới để kiểm tra ngay. |
| `https://phishing-ai-api.onrender.com/*` | Gọi API kiểm tra của ScamShield-AI. |
| `<all_urls>` | Chèn banner cảnh báo vào trang Nguy hiểm / Nghi ngờ. |

Extension **không thu thập, không gửi đi đâu khác** ngoài URL của trang bạn
đang mở tới API kiểm tra của ScamShield-AI. Không có tài khoản, không theo
dõi lịch sử duyệt web của bạn.

## Cấu hình

`config.js` giữ 2 địa chỉ dùng chung:

- `API_BASE` — API kiểm tra (mặc định `https://phishing-ai-api.onrender.com`).
- `SITE_URL` — website ScamShield-AI (mặc định
  `https://kiemtratenmien.vercel.app` — **đổi thành domain Vercel
  thật nếu khác**).

## Đóng gói lại sau khi sửa code

```bash
python3 extension/build_zip.py
# -> frontend/scamshield-extension.zip (commit cả code lẫn zip)
```

## File trong thư mục này

| File | Vai trò |
| --- | --- |
| `manifest.json` | Khai báo extension (Manifest V3). |
| `config.js` | Địa chỉ API + website dùng chung. |
| `background.js` | Service worker: kiểm tra chủ động, cache, badge, thông báo. |
| `popup.html` / `popup.js` / `popup.css` | Cửa sổ popup khi bấm icon. |
| `content.js` | Banner cảnh báo chèn vào trang. |
| `icons/` | Icon khiên 16/32/48/128px (màu `--primary` #166534 của website). |
| `build_zip.py` | Script đóng gói zip cho website. |
