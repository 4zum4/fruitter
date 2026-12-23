[English](README.md) | [Tiếng Việt](README.vi.md)

# Fruitter

Tool decompile & khử obfuscate tĩnh viết bằng Rust cho Flutter AOT snapshot (Android ARM64), build ra đúng 1 file CLI (`fruitter`).

## Fruitter làm được gì

- **Đọc trực tiếp `libapp.so` (`--elf`)**: Giải mã thẳng Dart AOT snapshot cho **Dart 3.11.0** và **Dart 3.6.2**, xử lý được cả file ELF dump từ RAM bị mất section header (fallback sang đọc program header `PT_LOAD`). Gặp snapshot digest lạ sẽ báo lỗi rõ ràng thay vì đoán bừa.
- **Đọc đầu vào bổ trợ (tùy chọn)**: Nhận thư mục dump của Blutter (`--blutter`), file `objects.json` của Jadart (`--jadart`), hoặc map từ `--save-obfuscation-map` của Dart (`--symbols`) nếu có.
- **Lift ARM64 & khử obfuscate nhiều lượt**: Nâng các idiom của Dart AOT (dispatch table, switchable call, cấp phát TLAB, thanh ghi null/write-barrier/compressed-pointer) lên LIR → CFG/SSA/MIR; chuẩn hóa ABI (mem2reg, copy propagation), đối chiếu chữ ký mờ (`SignatureDb`), khôi phục qua JSON key & anchor, suy luận kiểu và đặt lại tên xác định.
- **Xuất pseudo-Dart kèm bộ kiểm chứng**: Sinh mã giả Dart tuyến tính (`linear/`, dùng `goto`) và mã giả có cấu trúc (`hir/`), có verifier kiểm tra lại ở các tầng SSA, MIR và HIR.

## Cài đặt & Build

Cần chuẩn bị:
- **Rust 1.85+** (workspace dùng Rust `edition = "2024"`).
- **Trình biên dịch C** để build `capstone` và `mimalloc` đi kèm: Visual Studio Build Tools (MSVC C++) hoặc MinGW trên Windows; `gcc`/`clang` (`build-essential`) trên Linux; Xcode Command Line Tools (`xcode-select --install`) trên macOS.

Clone và build bản release:

```bash
git clone https://github.com/4zum4/fruitter.git
cd fruitter
cargo build --workspace --release
```

File chạy sau khi build nằm ở `target/release/fruitter` (trên Windows là `target\release\fruitter.exe`).

Chạy kiểm tra format, clippy và test:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test --workspace` chạy được luôn sau khi clone bằng các fixture mẫu trong `testdata/` (các bài test nặng dùng binary thật sẽ tự động bỏ qua nếu máy bạn chưa có sẵn file APK/ELF).

## Cách sử dụng

Ngoại trừ `sigmerge` và `eval`, các lệnh bên dưới đều nhận `--elf <libapp.so>` hoặc `--blutter <dir>` làm đầu vào chính (chọn một trong hai).

### Có cần tải thêm Blutter hay Jadart không?

**Không.** `fruitter` chạy độc lập hoàn toàn với cờ `--elf`.

- **Hỗ trợ sẵn qua `--elf`**: Hiện tại build sẵn dialect cho **Dart 3.11.0** và **Dart 3.6.2**. Với hai phiên bản này, chỉ cần trỏ thẳng `--elf` vào `libapp.so` là chạy.
- **Khi nào mới cần Blutter (`--blutter` — tùy chọn)**: Chỉ khi bạn gặp `libapp.so` thuộc phiên bản Dart khác chưa có dialect native trong `fruitter` (khi đó `--elf` sẽ báo lỗi unsupported digest). Lúc này mới cần dùng Blutter dump ra `pp.txt`, `objs.txt`, `asm/` rồi đưa thư mục đó vào `--blutter`.
- **Khi nào mới cần Jadart (`--jadart` — tùy chọn)**: Chỉ khi bạn đã chạy Jadart sẵn và muốn ghép thêm metadata trong `objects.json` vào kết quả; không dùng thì bỏ qua cờ này.

### 1. `analyze` — Khử obfuscate và decompile snapshot

```bash
# Phân tích black-box (khi bạn chỉ có libapp.so trích ra từ APK)
fruitter analyze --elf path/to/libapp.so --out out/ --emit map,linear,structured

# Phân tích black-box kèm signature corpus DB (tăng tỷ lệ nhận diện Dart SDK / package bên thứ ba)
fruitter analyze --elf path/to/libapp.so --sig-db corpus.json --out out/ --emit map,linear,structured

# Dùng dump Blutter (khi snapshot thuộc phiên bản Dart chưa hỗ trợ --elf)
fruitter analyze --blutter path/to/obf_blutter_dir --sig-db corpus.json --out out/ --emit map,linear,structured

# Gray-box / kết hợp thêm (chỉ dùng nếu có sẵn output Jadart hoặc obfuscation map lúc build)
fruitter analyze --elf path/to/libapp.so --jadart path/to/jadart_dir --symbols flutter_obfuscation_map.json --out out/
```

> **Lưu ý cho trường hợp black-box**: Nếu chỉ giải nén `libapp.so` từ APK phát hành, bạn **không cần** truyền `--symbols` hay `--jadart`. File `flutter_obfuscation_map.json` không có trong APK; nó chỉ được `gen_snapshot` xuất ra lúc build khi dev bật `--extra-gen-snapshot-options=--obfuscate,--save-obfuscation-map=<path>` (dạng mảng JSON phẳng `[original, obfuscated, ...]`), nên chỉ dùng khi audit nội bộ (gray-box) hoặc đo độ chính xác (`eval`).

Các cờ chính:
- `--elf <path>`: Đường dẫn tới `libapp.so`.
- `--blutter <dir>`: Thư mục output của Blutter (`pp.txt`, `objs.txt`, `asm/`).
- `--out <dir>`: Thư mục lưu kết quả.
- `--jadart <dir>`: (Tùy chọn) Thư mục chứa `objects.json` của Jadart.
- `--sig-db <file>`: (Tùy chọn) File `SignatureDb` JSON tạo bằng `siggen` / `sigmerge`.
- `--symbols <file>`: (Tùy chọn) File JSON từ `--save-obfuscation-map` của Dart (gray-box / audit nội bộ).
- `--emit <list>`: Chọn đầu ra cần xuất, cách nhau bằng dấu phẩy: `map`, `linear`, `structured` (mặc định: `map,linear`).
- `--min-score <float>`: Ngưỡng điểm khớp tối thiểu (mặc định: `0.75`).
- `--min-json-keys <usize>`: Số JSON key tối thiểu để khôi phục selector (mặc định: `3`).
- `--allow-sig-version-mismatch`: Cho phép dùng `SignatureDb` lệch phiên bản Dart / pointer mode (nhân hệ số phạt `0.80x` ở Pass 2).

Kết quả xuất ra trong `--out <dir>`:
- `symbol_map.json`: Bảng ánh xạ tên hàm/field kèm provenance và điểm tin cậy.
- `report.json`: Thống kê số hàm, tỷ lệ opaque, số symbol đổi tên được và lỗi verifier (nếu có).
- `linear/`: `manifest.json` và các file pseudo-Dart tuyến tính (`.dart`).
- `hir/`: `manifest.json` và các file pseudo-Dart có cấu trúc (`*.hir.dart`) khi `--emit` có `structured`.

### 2. `inspect` — Soi một hàm cụ thể qua từng tầng IR

Tìm theo địa chỉ (`0x...` hoặc thập phân) hoặc một đoạn tên hàm:

```bash
fruitter inspect --elf path/to/libapp.so --func 0x1000 --stage hir
fruitter inspect --blutter path/to/blutter_dir --func fromJson --stage linear
```

- `--elf <path>` / `--blutter <dir>`: Nguồn snapshot.
- `--func <addr_or_name>`: Địa chỉ hoặc chuỗi con tên hàm.
- `--stage <stage>`: Tầng muốn in: `lir`, `mir`, `linear`, hoặc `hir` (mặc định: `lir`).

### 3. `siggen` — Tạo Signature DB từ bản build không obfuscate

```bash
fruitter siggen --elf path/to/plain_libapp.so --out sigs.json --dart-version 3.11.0 --arch android-arm64
```

- `--elf <path>` / `--blutter <dir>`: Bản snapshot chưa obfuscate.
- `--out <file>`: Đường dẫn file JSON đầu ra.
- `--dart-version <str>`, `--snapshot-hash <str>`, `--arch <str>` (mặc định: `android-arm64`).

### 4. `sigmerge` — Gộp nhiều Signature DB thành một corpus

```bash
fruitter sigmerge --in app1_sigs.json --in app2_sigs.json --out corpus.json
```

- `--in <file>`: File `SignatureDb` đầu vào (lặp lại cờ cho mỗi file).
- `--out <file>`: File DB sau khi gộp.
- `--packages-only <bool>`: Chỉ giữ signature thuộc `dart:` / `package:` (mặc định: `true`).
- `--exclude-package <name>`: Loại bớt package khỏi corpus (lặp lại cho mỗi package).

### 5. `audit-gaps` — Thống kê phần chưa lift / dựng cấu trúc hết

```bash
fruitter audit-gaps --elf path/to/libapp.so --verify --top 20 --out gaps.json
```

- `--elf <path>` / `--blutter <dir>`: Nguồn snapshot.
- `--top <usize>`: Số mẫu `OpaqueAsm`, `UnresolvedRegister` và nhánh `goto` fallback đứng đầu (mặc định: `20`).
- `--verify`: Chạy luôn SSA/MIR/HIR verifier trên toàn bộ hàm.
- `--out <file>`: (Tùy chọn) Xuất báo cáo ra JSON.

### 6. `eval` — Chấm điểm độ chính xác khử obfuscate

So sánh `symbol_map.json` với bản build không obfuscate hoặc file obfuscation map gốc:

```bash
fruitter eval --obf-map out/symbol_map.json --ground-truth path/to/plain_libapp.so --obfuscation-map flutter_obfuscation_map.json --out out/eval.json
```

- `--obf-map <file>`: File `symbol_map.json` từ bước `analyze`.
- `--ground-truth <path>`: Thư mục Blutter không obfuscate hoặc file `libapp.so` gốc.
- `--obfuscation-map <file>`: (Tùy chọn) File `--save-obfuscation-map` để đối chiếu đúng từng cặp tên.
- `--out <file>`: (Tùy chọn) File JSON kết quả (mặc định lưu thành `eval.json` cùng thư mục `--obf-map`).

## Cấu trúc các crate

| Crate | Phụ trách |
|---|---|
| `fruitter-core` | ID ổn định, provenance, snapshot model, LIR/MIR, type lattice, CFG/SSA, verifier, pass manager |
| `fruitter-frontend` | Decoder Native ELF / Dart AOT (`Dart 3.11.0`, `Dart 3.6.2`), parser Blutter, parser obfuscation map, adapter Jadart, hybrid reconciler |
| `fruitter-lifter` | Lifter ARM64 Dart AOT (dispatch table, switchable call, TLAB, thanh ghi null/write-barrier/compressed-pointer) |
| `fruitter-deobf` | Classifier, chuẩn hóa ABI, Signature DB mờ, khôi phục JSON selector & anchor, type inference, rename resolver, function pairing |
| `fruitter-emit` | Xuất `symbol_map.json`, `report.json`, `audit-gaps`, pseudo-Dart tuyến tính (`goto`), structurer HIR & verifier |
| `fruitter-cli` | Binary CLI (`analyze`, `inspect`, `siggen`, `sigmerge`, `audit-gaps`, `eval`) |
| `fruitter-session` | Engine tương tác headless cho GUI: chỉ mục tìm kiếm/xref hợp nhất, cache tầm nhìn hàm LRU kèm bản đồ đồng bộ ASM↔HIR, lệnh đổi tên undo được, layout CFG Sugiyama, lưu trữ `.frproj.json`, deobf nhẹ streaming (nằm trong build mặc định, test headless được) |
| `fruitter-gui` | Binary GUI desktop (`eframe`/`egui`/`egui_dock`): đồ thị CFG kiểu IDA, ASM+HIR cạnh nhau, bảng lệnh tìm kiếm, đổi tên trực tiếp. Build tùy chọn — bị loại khỏi `default-members` để CI headless không phải kéo OpenGL |

## GUI Desktop (tùy chọn)

Giao diện tương tác kiểu IDA trên cùng lõi phân tích — output CLI giữ nguyên từng byte dù có build GUI hay không.

```bash
cargo build -p fruitter-gui --release
# Windows: target\release\fruitter-gui.exe [libapp.so | app.frdb | project.frproj.json | blutter-dir]
```

Tính năng:
- **Fruitter Database (`.frdb`)**: Cơ sở dữ liệu nhị phân nén kiểu IDA (`File → Open/Save Database`, `fruitter-gui app.frdb`), mở lại tức thì không cần parse ELF hay chạy Capstone lại, chạy độc lập kể cả khi đã di chuyển/xóa `.so` gốc, giữ trọn kết quả Auto-Deobf + overlay + bookmark + vị trí cuối, lưu bất đồng bộ kèm thanh tiến trình (`Ctrl+S` lưu thẳng vào file `.frdb` đang gắn). Hỗ trợ mở trực tiếp `.frproj.json` từ dòng lệnh.
- **Xem Code & CFG tương tác**: Thanh ngăn kéo co giãn `ASM | HIR` và `Graph | HIR` (kéo để đổi tỷ lệ, double-click để reset), 2 nút chế độ gọn (`ASM + HIR` | `Graph`) kèm bật/tắt panel HIR cạnh Graph qua chuột phải, Graph View CFG (pan/zoom, cạnh nhánh/back-edge/handler có màu, LOD, minimap), ASM + HIR/Linear Dart cạnh nhau đồng bộ 2 chiều và double-click nhảy hàm.
- **Điều hướng, Tìm kiếm & Xrefs**: Bảng `Search Results` cố định (`Ctrl+K` / `Ctrl+Shift+F`, sắp xếp theo cột, tùy chọn phân biệt hoa/thường, tiền tố `f:` `s:` `c:` `d:` `a:`), bảng tìm kiếm nhanh (`Ctrl+P`), panel `Xrefs` theo ngữ cảnh (`X`, lịch sử `[←]`, độc lập với hàm đang mở, hiển thị đúng địa chỉ `[pp+...]` và đối chiếu bản sao ObjectPool cho chuỗi `[heap]`).
- **Chỉnh sửa, Deobf & Xuất**: Đổi tên trực tiếp (`N`/`F2`) cho hàm/class/field/biến local kèm undo/redo, comment (`;`), bookmark (`Ctrl+D`), Auto-Deobf streaming tích hợp (không giữ bulk MIR, hủy được), lưu/nạp project (`.frproj.json`, ghi nguyên tử) và xuất `symbol_map.json`, thư mục HIR streaming bất đồng bộ (kèm tiến trình/hủy), `ida_script.py`.
- **Tối ưu desktop**: Thoát tức thì qua `on_exit` kèm autosave tự động khi có thay đổi chưa lưu, cỡ cửa sổ mặc định `1280×740` vừa khít màn hình 1080p@125% DPI, UI chạy theo sự kiện (~0% CPU/GPU khi rảnh, `F12` hiện repaints/sec).

| Phím | Hành động |
|---|---|
| `Space` | Chuyển `ASM + HIR` ↔ `Graph` |
| `N` / `F2` | Đổi tên symbol/class/field/biến tại con trỏ |
| `;` | Comment tại địa chỉ hiện tại |
| `X` | Panel Xrefs (Direct Callers/Callees vs Selector/Pool) |
| `G` | Nhảy tới địa chỉ/hàm |
| `Ctrl+K` / `Ctrl+Shift+F` | Bảng kết quả tìm kiếm cố định |
| `Ctrl+P` | Bảng tìm kiếm nhanh |
| `Esc` / `Alt+Left` / `Alt+Right` | Lui / tới trong lịch sử điều hướng |
| `F` | Căn đồ thị vừa màn hình |
| `Ctrl+D` | Đánh dấu bookmark |
| `Ctrl+Z` / `Ctrl+Y` / `Ctrl+S` | Undo / Redo / Lưu `.frdb` hoặc `.frproj.json` |
| `F12` | Lớp phủ chẩn đoán |

Biến môi trường: `FRUITTER_GUI_LOG=debug`, `FRUITTER_GRAPH_MAX_BLOCKS=<N>` (ngưỡng Scale Guard CFG, mặc định 400).

## Miễn trừ trách nhiệm

Fruitter được tạo ra phục vụ **học tập, nghiên cứu bảo mật, phân tích mã độc và pentest/audit được cấp phép**.

- Chỉ phân tích các ứng dụng, file nhị phân thuộc quyền sở hữu của bạn hoặc có **văn bản cho phép rõ ràng** từ chủ sở hữu.
- Bạn tự chịu hoàn toàn trách nhiệm trong việc tuân thủ pháp luật và các điều khoản liên quan tại nơi mình sử dụng công cụ.
- Phần mềm được cung cấp nguyên trạng (**"AS IS"**), không kèm bất kỳ bảo đảm nào. Tác giả và người đóng góp không chịu trách nhiệm đối với mọi hành vi sử dụng sai mục đích hay thiệt hại phát sinh.

## Credit

Dự án này học hỏi và kế thừa rất nhiều từ cộng đồng dịch ngược Flutter/Dart mã nguồn mở:

- **[Blutter](https://github.com/worawit/blutter)** (Worawit) — Công cụ tiên phong cho dịch ngược Flutter/Dart AOT. Fruitter hỗ trợ đọc thẳng định dạng dump của Blutter (`pp.txt`, `objs.txt`, `asm/`) qua `--blutter` và kế thừa nhiều khái niệm phân tích Dart AOT từ đây.
- **[Jadart](https://github.com/IR0NBYTE/Jadart)** (IR0NBYTE) — Trình decompile Flutter với nguyên tắc hiển thị trung thực các phần chưa mô hình hóa thay vì đoán bừa, cùng định dạng `objects.json` truyền cảm hứng trực tiếp cho emitter và cơ chế `--jadart` của Fruitter.

## Giấy phép

Phát hành theo [MIT License](LICENSE).
