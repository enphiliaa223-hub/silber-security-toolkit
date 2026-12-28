# Platform Support and Verification

SILBER is written in portable Rust, but a workspace build on one operating system does not establish support on another. Status below distinguishes targets from completed verification. Check the latest CI run for current automated results.

| Target | Automated compile/check/tests | Runtime verification | Current status |
|---|---|---|---|
| Windows 10 x86_64 | `windows-latest` runner is Windows Server, not Windows 10 | Not separately tested | Not verified |
| Windows 11 x86_64 | `windows-latest` (Windows Server 2025) quality gates and release package passed | Local CLI and workspace tests verified on Windows 11 Home x86_64 (build 26300); interactive TUI requires a manual terminal walkthrough | Partially verified |
| Ubuntu/Debian x86_64 | `ubuntu-latest` quality gates and release package passed | Not runtime-tested in this development environment | CI verified; runtime unverified |
| Fedora x86_64 | Not distribution-tested | Not runtime-tested | Not tested |
| Arch Linux x86_64 | Not distribution-tested | Not runtime-tested | Not tested |
| Linux ARM64 | `ubuntu-24.04-arm` quality gates and release package passed | Not runtime-tested in this development environment | CI verified; runtime unverified |
| macOS Intel x86_64 | `macos-15-intel` quality gates and release package passed | No local runtime test | CI verified; runtime unverified |
| macOS Apple Silicon ARM64 | `macos-latest` quality gates and package passed in run 52276973806. The latest checksum-workflow rerun was cancelled before runner startup after repeated queue delays; no artifact was generated for that run. | No local runtime test | Partially verified; latest package retry blocked by runner capacity |
| Android ARM64 / Termux | No Termux device/emulator test is available | Not tested | Experimental; not verified |

## Portability notes

- SQLite uses SQLx and the existing migrations. Database paths are selected with `directories::ProjectDirs`; `SILBER_DATABASE_PATH` overrides the path. Storage creates parent directories before opening a file-backed database.
- DNS resolution uses the configured system resolver through Hickory. Resolver behavior and network reachability can vary by OS and network.
- HTTPS requests use bounded timeouts and certificate/hostname verification; SILBER does not disable verification to work around platform trust-store issues.
- System audit coverage is platform-specific. POSIX permission checks are not available on Windows and are reported as partial/not evaluated rather than passed.
- The TUI relies on Crossterm and Ratatui terminal input and cursor capabilities. Narrow layouts are supported in code, but terminal emulators and Android keyboard mappings can differ.
- Android/Termux is not considered supported until a native build and an on-device or emulator runtime walkthrough succeed. A Linux Android-target cross-compile, if added to CI, remains compile-only evidence.

## CI

Run 52281319999 built and passed quality gates on Windows x86_64, Linux x86_64/ARM64, and macOS Intel. Four candidate archives and checksum files were downloaded and independently verified; Apple Silicon's job was cancelled before its steps started after repeated runner-allocation delays. Run 52276973806 had previously passed all five matrix jobs before the checksum-manifest-only workflow correction. These hosted builds do not establish interactive/runtime support on every named OS version, Linux distribution, or Android device. The artifacts are GitHub Actions workflow artifacts, not formal release assets.
