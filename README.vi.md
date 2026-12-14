[English](README.md) | [Tiếng Việt](README.vi.md)

# Fruitter

**Fruitter** là công cụ dịch ngược và khử làm rối mã nguồn tĩnh (static deobfuscator & decompiler) viết hoàn toàn bằng Rust cho các Flutter AOT snapshot (Android ARM64), đóng gói thành một tệp nhị phân CLI duy nhất (`fruitter`).

---

## Tính năng chính

- **Đa dạng Frontend đầu vào**:
  - **Native ELF (`--elf <libapp.so>`)**: Giải mã trực tiếp Dart AOT snapshot cho các phiên bản được hỗ trợ (`Dart 3.11.0`, `Dart 3.6.2`), bao gồm cả các tệp ELF dump từ bộ nhớ bị thiếu section header (thông qua fallback đọc program header `PT_LOAD`). Các snapshot digest chưa được hỗ trợ sẽ báo lỗi rõ ràng kèm thông tin chẩn đoán thay vì đoán mò.
  - **Blutter Dump (`--blutter <dir>`)**: Đọc thư mục đầu ra của Blutter (`pp.txt`, `objs.txt` và `asm/`).
  - **Jadart Hybrid Reconciler (`--jadart <dir>`)**: Kết hợp thêm metadata từ tệp `objects.json` do Jadart xuất ra.
  - **Flutter Obfuscation Map (`--symbols <map.json>`)**: Kết hợp tệp JSON từ `--save-obfuscation-map` của Dart khi có sẵn.
- **Quy trình nâng IR, khử làm rối & kiểm chứng**:
  - **ARM64 Dart AOT Lifter**: Nâng các mẫu đặc trưng của Dart AOT (dispatch table, switchable call, cấp phát TLAB, thanh ghi null/write-barrier/compressed-pointer) sang LIR/CFG/SSA/MIR.
  - **Chuẩn hóa ABI & Khử làm rối đa lượt**: Chuẩn hóa mem2reg/copy-propagation, đối chiếu dấu vân tay mờ (`SignatureDb`), khôi phục JSON selector và anchor, suy luận kiểu trên lưới hữu hạn (finite-lattice), và đổi tên xác định (deterministic).
  - **Xuất mã giả Dart tuyến tính & có cấu trúc**: Xuất mã giả Dart tuyến tính (`linear/`, dùng `goto`) và mã giả Dart có cấu trúc HIR (`hir/`), kèm bộ kiểm chứng (verifier) tích hợp cho SSA, MIR và HIR.

---

## Yêu cầu hệ thống & Hướng dẫn Build

### Yêu cầu trước khi build

- **Rust toolchain 1.85+** (sử dụng Rust `edition = "2024"`).
- **Trình biên dịch C** (cần để biên dịch các thư viện `capstone` và `mimalloc` đi kèm):
  - **Windows**: Visual Studio Build Tools (MSVC C++ workload) hoặc MinGW.
  - **Linux**: `gcc` hoặc `clang` (`build-essential`).
  - **macOS**: Xcode Command Line Tools (`xcode-select --install`).

### Biên dịch từ mã nguồn

```bash
git clone https://github.com/4zum4/fruitter.git
cd fruitter
cargo build --workspace --release
```

Tệp thực thi sau khi build nằm tại:
- Linux / macOS: `target/release/fruitter`
- Windows: `target\release\fruitter.exe`

### Kiểm tra chất lượng mã & chạy test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test --workspace` chạy trực tiếp ngay sau khi clone nhờ các fixture tổng hợp đi kèm trong `testdata/` (các bài test tích hợp dùng binary thật sẽ tự động bỏ qua nếu không có tệp APK/ELF cục bộ).

---

## Hướng dẫn sử dụng

Tất cả các lệnh con đều nhận `--elf <libapp.so>` hoặc `--blutter <dir>` (chỉ chọn một trong hai) làm đầu vào snapshot chính, ngoại trừ `sigmerge` và `eval`.

### Chế độ chạy độc lập & Phiên bản Dart hỗ trợ

`fruitter` là một tệp thực thi độc lập — bạn **không cần cài đặt Blutter hay Jadart** để phân tích `libapp.so` qua `--elf`.

- **Hỗ trợ giải mã native `--elf` có sẵn**: Hiện tại hỗ trợ sẵn **Dart 3.11.0** và **Dart 3.6.2**.
- **Khi nào mới cần Blutter (`--blutter` — tùy chọn)**: Chỉ khi bạn gặp `libapp.so` thuộc phiên bản Dart khác chưa có dialect native trong `fruitter` (lúc đó `--elf` sẽ báo lỗi unsupported digest). Khi ấy bạn mới cần dùng Blutter dump ra `pp.txt`, `objs.txt`, `asm/` rồi truyền thư mục đó vào `--blutter`.
- **Khi nào mới cần Jadart (`--jadart` — tùy chọn)**: Chỉ khi bạn đã chạy Jadart sẵn và muốn ghép thêm metadata trong `objects.json` vào kết quả của `fruitter`; không dùng thì bỏ qua cờ này.

### 1. `analyze` — Khử làm rối và dịch ngược snapshot

Phân tích trực tiếp tệp `libapp.so` hoặc thư mục dump của Blutter:

```bash
# Phân tích black-box (khuyên dùng khi bạn chỉ có libapp.so trích xuất từ APK)
fruitter analyze --elf path/to/libapp.so --out out/ --emit map,linear,structured

# Phân tích black-box kết hợp cơ sở dữ liệu chữ ký (tăng độ phủ khôi phục SDK/package bên thứ ba)
fruitter analyze --elf path/to/libapp.so --sig-db corpus.json --out out/ --emit map,linear,structured

# Phân tích black-box từ thư mục dump của Blutter
fruitter analyze --blutter path/to/obf_blutter_dir --sig-db corpus.json --out out/ --emit map,linear,structured

# Tùy chọn nâng cao / gray-box (chỉ dùng khi bạn có sẵn dữ liệu Jadart và/hoặc obfuscation map lúc build)
fruitter analyze --elf path/to/libapp.so --jadart path/to/jadart_dir --symbols flutter_obfuscation_map.json --out out/
```

> **Lưu ý khi phân tích black-box**: Nếu bạn chỉ trích xuất `libapp.so` từ APK phát hành, **bạn không cần truyền `--symbols` hay `--jadart`** — chỉ cần chạy `fruitter analyze --elf path/to/libapp.so --out out/ --emit map,linear,structured` (có thể kèm `--sig-db` nếu có).
>
> Tệp `flutter_obfuscation_map.json` **không** nằm trong APK phát hành; nó chỉ được trình biên dịch Dart tạo ra tại thời điểm build (`--extra-gen-snapshot-options=--obfuscate,--save-obfuscation-map=<path>`) dưới dạng mảng JSON phẳng `[tên_gốc, tên_đã_obfuscate, ...]` và chỉ dùng cho trường hợp audit nội bộ (gray-box) hoặc đo kiểm (`eval`).

**Các tham số**:
- `--elf <path>`: Đường dẫn tệp `libapp.so` (Dart AOT snapshot).
- `--blutter <dir>`: Thư mục đầu ra của Blutter (`pp.txt`, `objs.txt`, `asm/`).
- `--out <dir>`: Thư mục lưu kết quả đầu ra.
- `--jadart <dir>`: (Tùy chọn) Thư mục chứa `objects.json` của Jadart để đối chiếu kết hợp.
- `--sig-db <file>`: (Tùy chọn) Tệp JSON `SignatureDb` tạo bởi `siggen` / `sigmerge`.
- `--symbols <file>`: (Tùy chọn) Tệp JSON `--save-obfuscation-map` sinh lúc build của Dart (chỉ dùng cho audit gray-box; không có trong APK phát hành).
- `--emit <list>`: Danh sách đầu ra cách nhau bởi dấu phẩy: `map`, `linear`, `structured` (mặc định: `map,linear`).
- `--min-score <float>`: Ngưỡng điểm khớp tối thiểu (mặc định: `0.75`).
- `--min-json-keys <usize>`: Số khóa JSON tối thiểu cho bước khôi phục selector (mặc định: `3`).
- `--allow-sig-version-mismatch`: Cho phép dùng `SignatureDb` khác phiên bản Dart / chế độ con trỏ (áp dụng hệ số phạt điểm `0.80x` ở Pass 2).

**Tệp đầu ra** (trong `--out <dir>`):
- `symbol_map.json`: Bảng ánh xạ tên hàm/trường kèm nguồn gốc (`provenance`) và điểm tin cậy.
- `report.json`: Thống kê phân tích, tỷ lệ opaque, số hàm được đổi tên và kết quả kiểm chứng.
- `linear/`: `manifest.json` và các tệp mã giả Dart tuyến tính (`.dart`).
- `hir/`: `manifest.json` và các tệp mã giả Dart có cấu trúc (`*.hir.dart`) khi bật `structured` trong `--emit`.

### 2. `inspect` — Kiểm tra một hàm cụ thể qua từng tầng IR

Kiểm tra hàm theo địa chỉ (`0x...` hoặc thập phân) hoặc một phần tên hàm:

```bash
fruitter inspect --elf path/to/libapp.so --func 0x1000 --stage hir
fruitter inspect --blutter path/to/blutter_dir --func fromJson --stage linear
```

**Các tham số**:
- `--elf <path>` / `--blutter <dir>`: Nguồn snapshot.
- `--func <addr_or_name>`: Địa chỉ hàm (hex/thập phân) hoặc đoạn tên hàm.
- `--stage <stage>`: Tầng IR muốn xem: `lir`, `mir`, `linear`, hoặc `hir` (mặc định: `lir`).

### 3. `siggen` — Tạo cơ sở dữ liệu chữ ký (Signature DB)

Tạo tệp `SignatureDb` từ một tệp `libapp.so` hoặc thư mục Blutter chưa làm rối:

```bash
fruitter siggen --elf path/to/plain_libapp.so --out sigs.json --dart-version 3.11.0 --arch android-arm64
```

**Các tham số**:
- `--elf <path>` / `--blutter <dir>`: Nguồn snapshot chưa obfuscate.
- `--out <file>`: Đường dẫn tệp JSON `SignatureDb` đầu ra.
- `--dart-version <str>`, `--snapshot-hash <str>`, `--arch <str>` (mặc định: `android-arm64`).

### 4. `sigmerge` — Gộp nhiều Signature DB thành một corpus

Gộp nhiều tệp `SignatureDb` thành một cơ sở dữ liệu corpus khóa theo phiên bản:

```bash
fruitter sigmerge --in app1_sigs.json --in app2_sigs.json --out corpus.json
```

**Các tham số**:
- `--in <file>`: Tệp `SignatureDb` đầu vào (lặp lại cờ này cho mỗi tệp).
- `--out <file>`: Tệp DB sau khi gộp.
- `--packages-only <bool>`: Chỉ giữ chữ ký thuộc `dart:` / `package:` (mặc định: `true`).
- `--exclude-package <name>`: Loại trừ package khỏi corpus (lặp lại cho mỗi package).

### 5. `audit-gaps` — Đo lường khoảng trống nâng IR & dựng cấu trúc

Thống kê top mẫu `OpaqueAsm`, `UnresolvedRegister`, nhánh fallback `goto`, và tùy chọn chạy kiểm chứng SSA/MIR/HIR trên toàn bộ hàm:

```bash
fruitter audit-gaps --elf path/to/libapp.so --verify --top 20 --out gaps.json
```

**Các tham số**:
- `--elf <path>` / `--blutter <dir>`: Nguồn snapshot.
- `--top <usize>`: Số mẫu top cần liệt kê cho mỗi nhóm (mặc định: `20`).
- `--verify`: Chạy kiểm chứng SSA/MIR/HIR trên toàn bộ hàm.
- `--out <file>`: (Tùy chọn) Lưu kết quả ra tệp JSON.

### 6. `eval` — Đánh giá độ chính xác khử làm rối

So sánh `symbol_map.json` với bản build không làm rối (ground truth) hoặc với tệp obfuscation map của Dart:

```bash
fruitter eval --obf-map out/symbol_map.json --ground-truth path/to/plain_libapp.so --obfuscation-map flutter_obfuscation_map.json --out out/eval.json
```

**Các tham số**:
- `--obf-map <file>`: Đường dẫn tới `symbol_map.json` do `analyze` tạo ra.
- `--ground-truth <path>`: Thư mục Blutter không obfuscate hoặc tệp `libapp.so` gốc.
- `--obfuscation-map <file>`: (Tùy chọn) Tệp JSON `--save-obfuscation-map` để ghép cặp chính xác theo tên gốc đã obfuscate.
- `--out <file>`: (Tùy chọn) Đường dẫn tệp báo cáo JSON (mặc định là `eval.json` cạnh `--obf-map`).

---

## Kiến trúc workspace (Các Crate)

| Crate | Vai trò |
|---|---|
| `fruitter-core` | Định danh có thứ tự, provenance, mô hình snapshot, LIR/MIR, type lattice, CFG/SSA, verifier, trình quản lý pass xác định |
| `fruitter-frontend` | Bộ giải mã Native ELF / Dart AOT snapshot (`Dart 3.11.0`, `Dart 3.6.2`), parser Blutter, parser Flutter obfuscation-map, adapter Jadart, hybrid reconciler |
| `fruitter-lifter` | Bộ nâng đặc trưng ARM64 Dart AOT (dispatch table, switchable call, TLAB, thanh ghi null/write-barrier/compressed-pointer) |
| `fruitter-deobf` | Bộ phân loại, chuẩn hóa ABI, Signature DB mờ, khôi phục JSON selector & anchor, suy luận kiểu finite-lattice, đổi tên xác định, ghép cặp hàm |
| `fruitter-emit` | Xuất symbol map, report, thống kê gap, bộ phát mã giả Dart tuyến tính (`goto`), bộ dựng cấu trúc HIR & verifier |
| `fruitter-cli` | Công cụ dòng lệnh (`analyze`, `inspect`, `siggen`, `sigmerge`, `audit-gaps`, `eval`) |

---

## Tuyên bố miễn trừ trách nhiệm (Disclaimer)

> **LƯU Ý QUAN TRỌNG**: Fruitter được phát triển **chỉ nhằm mục đích giáo dục, nghiên cứu bảo mật phòng thủ, phân tích mã độc và kiểm thử/đánh giá bảo mật được ủy quyền hợp pháp**.
>
> - Chỉ sử dụng công cụ này đối với các tệp nhị phân, ứng dụng hoặc hệ thống thuộc quyền sở hữu của bạn hoặc bạn đã được **cấp phép rõ ràng bằng văn bản** để phân tích.
> - Người dùng tự chịu hoàn toàn trách nhiệm trong việc tuân thủ pháp luật hiện hành, các quy định địa phương/quốc tế và điều khoản dịch vụ liên quan.
> - Phần mềm được cung cấp theo nguyên trạng (**"AS IS"**), không kèm bất kỳ bảo đảm nào dù rõ ràng hay ngụ ý. Tác giả và những người đóng góp không chịu trách nhiệm pháp lý đối với mọi hành vi lạm dụng, thiệt hại hoặc hệ quả pháp lý phát sinh từ việc sử dụng công cụ này.

---

## Ghi công (Credits & Acknowledgements)

Fruitter được xây dựng dựa trên nền tảng tri thức từ các dự án dịch ngược Flutter/Dart mã nguồn mở:

- **[Blutter](https://github.com/worawit/blutter)** của Worawit — Công cụ tiên phong trong việc dịch ngược Flutter/Dart AOT. Fruitter hỗ trợ định dạng dump của Blutter (`pp.txt`, `objs.txt`, `asm/`) như một frontend chính và kế thừa các khái niệm phân tích Dart AOT từ dự án này.
- **[Jadart](https://github.com/IR0NBYTE/Jadart)** của IR0NBYTE — Trình dịch ngược Flutter với triết lý trung thực (luôn hiển thị rõ các lệnh hoặc khoảng trống chưa mô hình hóa thay vì đoán mò) cùng định dạng trao đổi `objects.json`, là nguồn cảm hứng cho thiết kế bộ xuất mã và tính năng đối chiếu kết hợp `--jadart` của Fruitter.

---

## Giấy phép

Phát hành theo giấy phép [MIT License](LICENSE).
