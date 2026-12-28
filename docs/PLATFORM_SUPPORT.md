# Platform Support and Verification

SILBER is written in portable Rust, but a workspace build on one operating system does not establish support on another. Status below distinguishes targets from completed verification. Check the latest CI run for current automated results.

| Target | Automated compile/check/tests | Runtime verification | Current status |
|---|---|---|---|
| Windows 10 x86_64 | `windows-latest` runner is Windows Server, not Windows 10 | Not separately tested | Not verified |
| Windows 11 x86_64 | `windows-latest` runner is Windows Server 2025 | Local CLI and workspace tests verified on Windows 11 Home x86_64 (build 26300); interactive TUI requires a manual terminal walkthrough | Partially verified |
| Ubuntu/Debian x86_64 | CI matrix | Not runtime-tested in this development environment | CI pending |
| Fedora x86_64 | Not distribution-tested | Not runtime-tested | Not tested |
| Arch Linux x86_64 | Not distribution-tested | Not runtime-tested | Not tested |
| Linux ARM64 | `ubuntu-24.04-arm` CI matrix | Not runtime-tested in this development environment | CI pending |
| macOS Intel x86_64 | `macos-15-intel` CI matrix | No local runtime test | CI pending |
| macOS Apple Silicon ARM64 | `macos-latest` CI matrix; `rustc -vV` records the runner target | No local runtime test | CI pending |
| Android ARM64 / Termux | No Termux device/emulator test is available | Not tested | Experimental; not verified |

## Portability notes

- SQLite uses SQLx and the existing migrations. Database paths are selected with `directories::ProjectDirs`; `SILBER_DATABASE_PATH` overrides the path. Storage creates parent directories before opening a file-backed database.
- DNS resolution uses the configured system resolver through Hickory. Resolver behavior and network reachability can vary by OS and network.
- HTTPS requests use bounded timeouts and certificate/hostname verification; SILBER does not disable verification to work around platform trust-store issues.
- System audit coverage is platform-specific. POSIX permission checks are not available on Windows and are reported as partial/not evaluated rather than passed.
- The TUI relies on Crossterm and Ratatui terminal input and cursor capabilities. Narrow layouts are supported in code, but terminal emulators and Android keyboard mappings can differ.
- Android/Termux is not considered supported until a native build and an on-device or emulator runtime walkthrough succeed. A Linux Android-target cross-compile, if added to CI, remains compile-only evidence.

## CI

The workflow runs formatting, workspace check, workspace tests, strict Clippy, release builds, and version/platform/architecture-named candidate archives with SHA-256 files on Windows x86_64, Linux x86_64/ARM64, and macOS Intel/Apple Silicon. CI results are pending. These runner results do not establish interactive/runtime support on every named OS version, Linux distribution, or Android device.
