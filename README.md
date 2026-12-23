[English](README.md) | [Tiếng Việt](README.vi.md)

# Fruitter

**Fruitter** is a pure-Rust static deobfuscator and decompiler for Flutter AOT snapshots (Android ARM64), compiled into a single CLI binary (`fruitter`).

---

## Key Features

- **Multiple Input Frontends**:
  - **Native ELF (`--elf <libapp.so>`)**: Directly decodes Dart AOT snapshots for supported dialects (`Dart 3.11.0`, `Dart 3.6.2`), including memory-dumped ELFs without section headers (via `PT_LOAD` program-header fallback). Unknown snapshot digests fail loudly with diagnostic metadata instead of guessing.
  - **Blutter Dump (`--blutter <dir>`)**: Parses Blutter output directories (`pp.txt`, `objs.txt`, and `asm/`).
  - **Jadart Hybrid Reconciler (`--jadart <dir>`)**: Merges optional `objects.json` metadata exported by Jadart.
  - **Flutter Obfuscation Map (`--symbols <map.json>`)**: Merges Dart `--save-obfuscation-map` JSON files when available.
- **Lifting, Deobfuscation & Verification Pipeline**:
  - **ARM64 Dart AOT Lifter**: Lifts dispatch tables, switchable calls, TLAB allocations, null/write-barrier/compressed-pointer register idioms into LIR/CFG/SSA/MIR.
  - **ABI Normalization & Multi-Pass Deobfuscation**: Performs mem2reg/copy-propagation normalization, fuzzy signature fingerprinting (`SignatureDb`), JSON selector and anchor recovery, finite-lattice type inference, and deterministic rename resolution.
  - **Linear & Structured Decompilation**: Emits linear pseudo-Dart (`linear/`, with `goto` control flow) and structured HIR pseudo-Dart (`hir/`), backed by built-in SSA, MIR, and HIR verifiers.

---

## Prerequisites & Build

### Prerequisites

- **Rust toolchain 1.85+** (uses Rust `edition = "2024"`).
- **C compiler toolchain** (required to compile bundled `capstone` and `mimalloc` dependencies):
  - **Windows**: Visual Studio Build Tools (MSVC C++ workload) or MinGW.
  - **Linux**: `gcc` or `clang` (`build-essential`).
  - **macOS**: Xcode Command Line Tools (`xcode-select --install`).

### Build from Source

```bash
git clone https://github.com/4zum4/fruitter.git
cd fruitter
cargo build --workspace --release
```

The compiled binary will be located at:
- Linux / macOS: `target/release/fruitter`
- Windows: `target\release\fruitter.exe`

### Quality Gates & Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test --workspace` runs out of the box using the synthetic fixtures bundled in `testdata/` (real-binary integration tests automatically skip when local APK/ELF fixtures are absent).

---

## Usage

All subcommands accept either `--elf <libapp.so>` or `--blutter <dir>` (mutually exclusive) as the primary snapshot input, except `sigmerge` and `eval`.

### Standalone Mode & Supported Dart Versions

`fruitter` is a standalone binary — you do **not** need Blutter or Jadart installed to analyze `libapp.so` via `--elf`.

- **Built-in native `--elf` support**: Currently supports **Dart 3.11.0** and **Dart 3.6.2** out of the box.
- **When you need Blutter (`--blutter` — optional)**: Only when `libapp.so` uses another Dart version that does not yet have a native dialect in `fruitter` (in which case `--elf` will report an unsupported digest error). In that case, dump `pp.txt`, `objs.txt`, and `asm/` with Blutter first and pass that directory to `--blutter`.
- **When you need Jadart (`--jadart` — optional)**: Only if you already ran Jadart and want to merge its `objects.json` metadata into `fruitter`'s analysis; otherwise simply omit `--jadart`.

### 1. `analyze` — Deobfuscate and Decompile a Snapshot

Analyze a native `libapp.so` or a Blutter dump directory:

```bash
# Black-box analysis (recommended when you only have libapp.so from an APK)
fruitter analyze --elf path/to/libapp.so --out out/ --emit map,linear,structured

# Black-box analysis with a signature corpus DB (improves third-party/Dart SDK recovery)
fruitter analyze --elf path/to/libapp.so --sig-db corpus.json --out out/ --emit map,linear,structured

# Black-box analysis from an obfuscated Blutter dump
fruitter analyze --blutter path/to/obf_blutter_dir --sig-db corpus.json --out out/ --emit map,linear,structured

# Optional hybrid / gray-box analysis (only if you also have Jadart output and/or a build-time obfuscation map)
fruitter analyze --elf path/to/libapp.so --jadart path/to/jadart_dir --symbols flutter_obfuscation_map.json --out out/
```

> **Note for black-box reverse engineering**: If you only extracted `libapp.so` from a release APK, **you do not need `--symbols` or `--jadart`** — just run `fruitter analyze --elf path/to/libapp.so --out out/ --emit map,linear,structured` (optionally with `--sig-db`).
>
> `flutter_obfuscation_map.json` is **not** shipped inside release APKs; it is produced at build time by Dart's compiler (`--extra-gen-snapshot-options=--obfuscate,--save-obfuscation-map=<path>`) as a flat JSON array `[original_name, obfuscated_name, ...]` and is intended only for gray-box/internal audits or benchmarking (`eval`).

**Options**:
- `--elf <path>`: Native `libapp.so` (Dart AOT snapshot) input.
- `--blutter <dir>`: Blutter output directory (`pp.txt`, `objs.txt`, `asm/`).
- `--out <dir>`: Output directory.
- `--jadart <dir>`: Optional Jadart directory containing `objects.json` for hybrid reconciliation.
- `--sig-db <file>`: Optional `SignatureDb` JSON file generated by `siggen` / `sigmerge`.
- `--symbols <file>`: Optional build-time Dart `--save-obfuscation-map` JSON (gray-box/audit use only; not present in shipped APKs).
- `--emit <list>`: Comma-separated emitters: `map`, `linear`, `structured` (default: `map,linear`).
- `--min-score <float>`: Minimum match score threshold (default: `0.75`).
- `--min-json-keys <usize>`: Minimum JSON keys for selector recovery (default: `3`).
- `--allow-sig-version-mismatch`: Allow using a `SignatureDb` from a different Dart version/pointer mode (applies a `0.80x` Pass-2 score penalty).

**Generated Outputs** (inside `--out <dir>`):
- `symbol_map.json`: Resolved function/field symbol mapping with provenance and scores.
- `report.json`: Analysis statistics, opaque ratio, rename counts, and verifier diagnostics.
- `linear/`: `manifest.json` and linear pseudo-Dart `.dart` files.
- `hir/`: `manifest.json` and structured pseudo-Dart `*.hir.dart` files (when `structured` is in `--emit`).

### 2. `inspect` — Inspect a Single Function Across IR Stages

Inspect a function by address (`0x...` or decimal) or name substring:

```bash
fruitter inspect --elf path/to/libapp.so --func 0x1000 --stage hir
fruitter inspect --blutter path/to/blutter_dir --func fromJson --stage linear
```

**Options**:
- `--elf <path>` / `--blutter <dir>`: Snapshot source.
- `--func <addr_or_name>`: Target function address (hex/decimal) or name fragment.
- `--stage <stage>`: IR stage to print: `lir`, `mir`, `linear`, or `hir` (default: `lir`).

### 3. `siggen` — Generate a Signature Database

Generate a `SignatureDb` from an unobfuscated `libapp.so` or Blutter dump:

```bash
fruitter siggen --elf path/to/plain_libapp.so --out sigs.json --dart-version 3.11.0 --arch android-arm64
```

**Options**:
- `--elf <path>` / `--blutter <dir>`: Unobfuscated snapshot source.
- `--out <file>`: Output `SignatureDb` JSON path.
- `--dart-version <str>`, `--snapshot-hash <str>`, `--arch <str>` (default: `android-arm64`).

### 4. `sigmerge` — Merge Signature Databases into a Corpus

Combine multiple `SignatureDb` files into one version-locked corpus DB:

```bash
fruitter sigmerge --in app1_sigs.json --in app2_sigs.json --out corpus.json
```

**Options**:
- `--in <file>`: Input `SignatureDb` file (repeat per file).
- `--out <file>`: Merged output DB path.
- `--packages-only <bool>`: Keep only `dart:` / `package:` signatures (default: `true`).
- `--exclude-package <name>`: Package name to exclude from the corpus (repeat per package).

### 5. `audit-gaps` — Measure Lifting & Structuring Gaps

Report top `OpaqueAsm`, `UnresolvedRegister`, and `goto` fallback patterns, and optionally run streaming SSA/MIR/HIR verification:

```bash
fruitter audit-gaps --elf path/to/libapp.so --verify --top 20 --out gaps.json
```

**Options**:
- `--elf <path>` / `--blutter <dir>`: Snapshot source.
- `--top <usize>`: Number of top patterns per category (default: `20`).
- `--verify`: Run SSA/MIR/HIR verification across all functions.
- `--out <file>`: Optional JSON output path.

### 6. `eval` — Evaluate Deobfuscation Accuracy

Compare a generated `symbol_map.json` against an unobfuscated ground-truth snapshot or a Dart obfuscation map:

```bash
fruitter eval --obf-map out/symbol_map.json --ground-truth path/to/plain_libapp.so --obfuscation-map flutter_obfuscation_map.json --out out/eval.json
```

**Options**:
- `--obf-map <file>`: Path to `symbol_map.json` produced by `analyze`.
- `--ground-truth <path>`: Unobfuscated Blutter dump directory or native `libapp.so`.
- `--obfuscation-map <file>`: Optional Dart `--save-obfuscation-map` JSON for exact pairing by obfuscated raw name.
- `--out <file>`: Optional JSON evaluation report path (defaults to `eval.json` next to `--obf-map`).

---

## Architecture (Workspace Crates)

| Crate | Responsibility |
|---|---|
| `fruitter-core` | Ordered IDs, provenance, snapshot model, LIR/MIR, type lattice, CFG/SSA, verifier, deterministic pass manager |
| `fruitter-frontend` | Native ELF / Dart AOT snapshot decoder (`Dart 3.11.0`, `Dart 3.6.2`), Blutter parser, Flutter obfuscation-map parser, Jadart adapter, hybrid reconciler |
| `fruitter-lifter` | ARM64 Dart AOT idiom lifter (dispatch table, switchable call, TLAB, null/write-barrier/compressed-pointer registers) |
| `fruitter-deobf` | Classifier, ABI normalization, fuzzy fingerprint DB, JSON selector & anchor recovery, finite-lattice type inference, deterministic resolver, pairing |
| `fruitter-emit` | Symbol map, report, gap audit, linear pseudo-Dart (`goto`) emitter, structured HIR emitter & verifier |
| `fruitter-cli` | CLI binary (`analyze`, `inspect`, `siggen`, `sigmerge`, `audit-gaps`, `eval`) |
| `fruitter-session` | Headless interactive engine for the GUI: unified search/xref indexes, LRU function-view cache with ASM↔HIR sync map, undoable rename commands, Sugiyama CFG layout, `.frproj.json` persistence, streaming lightweight deobf (in default workspace builds, fully testable headless) |
| `fruitter-gui` | Desktop GUI binary (`eframe`/`egui`/`egui_dock`): IDA-style CFG graph, side-by-side ASM+HIR, command palette, inline rename. **Opt-in build** — excluded from `default-members` so headless CI never pulls OpenGL |

---

## Desktop GUI (optional)

An IDA-style interactive front-end over the same analysis core — CLI output is unchanged (byte-for-byte) whether or not the GUI is built.

```bash
cargo build -p fruitter-gui --release
# Windows: target\release\fruitter-gui.exe [path-to-libapp.so | app.frdb | project.frproj.json | blutter-dir]
# Optional path argument opens an ELF, .frdb database, .frproj.json project, or Blutter dir directly.
```

Features:
- **Fruitter Database (`.frdb`)**: IDA-style compressed binary database (`File → Open/Save Database`, `fruitter-gui app.frdb`) that reopens instantly with zero ELF re-parse or Capstone disassembly, works standalone even if the original `.so` is moved/deleted, preserves Auto-Deobf results + user overlay + bookmarks + last location, and saves asynchronously with a progress bar (`Ctrl+S` saves directly to the attached `.frdb`).
- **Interactive Code & CFG Views**: Resizable `ASM | HIR` and `Graph | HIR` splitters (drag divider, double-click to reset), clean two-button mode toggle (`ASM + HIR` | `Graph`) with an on-demand HIR side panel via right-click in Graph, CFG Graph View (pan/zoom, colored branch/back/handler edges, LOD, minimap), and side-by-side ASM + HIR/Linear Dart with two-way click sync and double-click jump.
- **Navigation, Search & Xrefs**: Persistent `Search Results` table (`Ctrl+K` / `Ctrl+Shift+F`, sortable columns, case-sensitive option, prefixes `f:` `s:` `c:` `d:` `a:`), quick palette (`Ctrl+P`), context-sensitive `Xrefs` panel (`X`, `[←]` history, independent of the active function, exact `[pp+...]` string load sites, `[heap]` pool twin resolution).
- **Editing, Deobf & Exports**: Inline rename (`N`/`F2`) for functions/classes/fields/locals with undo/redo, comments (`;`), bookmarks (`Ctrl+D`), integrated streaming Auto-Deobf (no bulk MIRs retained, cancellable), `.frproj.json` project save/load (atomic writes), and exports (`symbol_map.json`, streaming async HIR directory export with cancel/progress, `ida_script.py`).
- **Desktop Ergonomics**: Fast `on_exit` teardown with automatic dirty autosave, `1280×740` default viewport sized for 1080p@125% DPI, and event-driven rendering (~0% CPU/GPU while idle; `F12` shows repaints/sec).

| Key | Action |
|---|---|
| `Space` | Toggle `ASM + HIR` ↔ `Graph` |
| `N` / `F2` | Rename symbol/class/field/local at cursor |
| `;` | Comment at current address |
| `X` | Xrefs panel (Direct Callers/Callees vs Selector/Pool candidates) |
| `G` | Jump to address/function |
| `Ctrl+K` / `Ctrl+Shift+F` | Persistent Search Results table |
| `Ctrl+P` | Quick search palette |
| `Esc` / `Alt+Left` / `Alt+Right` | Back / forward navigation |
| `F` | Fit graph to screen |
| `Ctrl+D` | Toggle bookmark |
| `Ctrl+Z` / `Ctrl+Y` / `Ctrl+S` | Undo / Redo / Save `.frdb` or `.frproj.json` |
| `F12` | Diagnostics overlay |

Env knobs: `FRUITTER_GUI_LOG=debug`, `FRUITTER_GRAPH_MAX_BLOCKS=<N>` (CFG scale guard, default 400).

---

## Disclaimer

> **IMPORTANT**: Fruitter is developed strictly for **educational purposes, defensive security research, malware analysis, and authorized security auditing**.
>
> - Only use this tool on binaries, applications, or systems that you own or for which you have **explicit written authorization** to analyze.
> - Users are solely responsible for ensuring their use of Fruitter complies with all applicable local, national, and international laws, regulations, and software license terms.
> - This software is provided **"AS IS"**, without warranty of any kind, express or implied. The authors and contributors assume no liability for any misuse, damages, or legal consequences arising from the use of this tool.

---

## Credits & Acknowledgements

Fruitter stands on the shoulders of open-source Flutter/Dart reverse-engineering research:

- **[Blutter](https://github.com/worawit/blutter)** by Worawit — Pioneering Flutter/Dart AOT reverse-engineering tool. Fruitter supports Blutter's dump format (`pp.txt`, `objs.txt`, `asm/`) as a first-class frontend and builds upon its Dart AOT analysis concepts.
- **[Jadart](https://github.com/IR0NBYTE/Jadart)** by IR0NBYTE — Flutter decompiler whose honesty-first decompilation philosophy (surfacing unmodeled instructions and gaps explicitly rather than printing guesses) and `objects.json` interchange format inspired Fruitter's emitter design and `--jadart` hybrid reconciler.

---

## License

Licensed under the [MIT License](LICENSE).
