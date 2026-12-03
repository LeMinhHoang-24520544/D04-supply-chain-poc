# detector-v2: thay đổi so với detector-final (318a9cf)

detector-final là bản đóng băng v1, đã đo mù trên heldout v2, bộ kín 2 và 500 gói sạch.
detector-v2 sửa các nguyên nhân gốc tìm được khi phân tích lỗi của các lượt đo đó.
Vì vậy các bộ trên trở thành **bộ dev** của v2. Số mù của v2 chỉ lấy từ bộ mới
(heldout v3, bộ kín 3) và chỉ chạy **một lần** trên tag `detector-v2`.

## Thay đổi

| # | File | Nguyên nhân gốc (đã kiểm chứng) | Sửa |
|---|------|---------------------------------|-----|
| 1 | `sandbox_runner.js`, `layer3_sandbox.py` (post-hoc, f9b3495) | Ghi vào thư mục tạm (`os.tmpdir()`) bị tính là vượt ranh giới (+40) | Thêm loại `FS_TEMP_WRITE`: không tính điểm, nhưng vẫn dùng cho luật dropper |
| 2 | `layer1_manifest.py`, `constants.py` (post-hoc, f9b3495) | Hook `prepack`/`postpack` bị chấm điểm dù không chạy khi cài từ registry | Chỉ báo INFO, không tính điểm |
| 3 | `constants.py` | Hook gọi `curl`/`wget` bằng đường dẫn tuyệt đối (`/usr/bin/...`) và hook `nslookup`/`dig` mang kết quả `$(...)` không bị bắt (5 gói sót ở bộ kín 2) | Regex nhận đường dẫn tuyệt đối; luật mới cho DNS mang kết quả lệnh |
| 4 | `sandbox_runner.js` | `ERR_ACCESS_DENIED` của permission model bị ghi là `SANDBOX_EVASION` (nhãn "Long Timer" ảo) | Ghi `PERMISSION_DENIED` mức INFO, không tính điểm |
| 5 | `sandbox_runner.js` | Mã gói crash làm mất toàn bộ telemetry (in một lần lúc kết thúc) | Bắt `uncaughtException`/`unhandledRejection`, vẫn in telemetry đã thu, có cờ chống in hai lần |
| 6 | `layer2_source.py` | URL giải mã được +40 chỉ vì nằm trong ngữ cảnh cài đặt hoặc gói có bằng chứng L1 khác, dù không dùng | Chỉ +40 khi cùng file có lệnh mạng, lệnh chạy hoặc eval. URL exfil và lệnh giải mã vẫn bị bắt như cũ |
| 7 | `layer3_sandbox.py` | `eval`/`new Function` và đọc biến môi trường nhạy cảm đứng một mình được +40/+35 (template engine, SDK cũng làm vậy) | Chỉ giữ điểm khi đi kèm hành động: mạng, tiến trình nguy hiểm, đụng file ngoài hoặc file nhạy cảm. Đứng một mình thì +10 LOW |
| 8 | `layer3_sandbox.py` | Spawn trong pha gọi thử export bị lọc bỏ trước khi kiểm tra "chạy chính file vừa ghi". Lỗi bị che vì trước đây ghi tmpdir được +40 | Spawn chạy file vừa ghi là dropper ở mọi pha |

Không sửa (có ghi vào báo cáo):
- Spam tea.xyz trong bộ kín 2: gói không có mã độc hành vi, không viết luật theo tên.
- 21 gói sạch còn báo nhầm ở heldout v2: là "bản sinh đôi" có hành vi giống hệt bản độc
  (gửi hostname lúc cài, tải nhị phân lúc cài, gọi mạng bằng URL mã hoá).
- Đã kiểm và bác bỏ: "require không dùng bật ngữ cảnh URL", "lỗi parser với bun/.mjs".

Test: `scripts/test_posthoc_fixes.py` (7) và `scripts/test_v2_fixes.py` (24). Toàn bộ: 64 passed.

## Đo trên bộ dev (máy MH, Docker Desktop, `D04_SANDBOX_MODE=container`)

| Bộ | v1: detector-final | v2 |
|---|---|---|
| 6 PoC | 3/3 độc, 0/3 sạch báo nhầm | 3/3 độc (160/90/50), 0/3 sạch báo nhầm |
| Evasion 460 | 320/320, báo nhầm 0/140 | 320/320, báo nhầm 0/140 |
| Heldout v1 (360) | 162/180, báo nhầm 0/180 | 162/180, báo nhầm 0/180 |
| Heldout v2 bản đầy đủ (240) | 108/120, báo nhầm 48/120 | 108/120, báo nhầm 21/120 |

Theo từng gói: không mất gói độc nào, không có gói báo nhầm mới.
Trên container, `uit-core-auth` và `uit-marker-lifecycle` thấp hơn số Windows inprocess
vì marker ghi vào `/tmp` (giờ là `FS_TEMP_WRITE`), nhưng vẫn MALICIOUS.

Đây là số dev (đã nhìn khi sửa), không phải số mù.

## detector-v2.1 (chỉ sửa phần in báo cáo, detector không đổi)

Lượt chạy heldout v3 đầu tiên trên tag `detector-v2` bị crash ở **phần in báo cáo**
của `benchmark/heldout/run_heldout.py`. Heldout v3 có kiểu che giấu chỉ dùng cho bản độc,
nên nhóm "sạch" của kiểu đó rỗng và phép tính tỉ lệ chia cho 0. Kết quả chưa được ghi ra file.
Bản v2.1 bỏ qua nhóm rỗng khi in (thêm 2 dòng). `git diff detector-v2 detector-v2.1 -- scripts/`
rỗng: các lớp phát hiện giống hệt, nên chạy lại cho ra đúng số đã in trước khi crash
(theo gói, quét tĩnh: 72/120 gói độc, 6/120 gói sạch báo nhầm).
