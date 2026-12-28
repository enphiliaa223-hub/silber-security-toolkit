# SILBER Usage

SILBER is a Rust terminal application. The current source version is `1.0.0-rc.1`; it is a release candidate, not a published v1.0 release. Read [Platform Support](PLATFORM_SUPPORT.md) before choosing a build target.

## Prerequisites

- A stable Rust toolchain from [rustup.rs](https://rustup.rs/).
- A native C/C++ toolchain for the platform. Windows builds require the MSVC C++ build tools; macOS builds require the Xcode command-line tools.
- A terminal that supports keyboard input and standard cursor control for the TUI.

Linux distribution prerequisites:

| Distribution | Packages |
|---|---|
| Debian / Ubuntu | `build-essential pkg-config libsqlite3-dev` |
| Fedora | `gcc pkgconf-pkg-config sqlite-devel` |
| Arch Linux | `base-devel pkgconf sqlite` |

SQLite is used for local history and Learning Lab progress. The application creates the parent directory for its configured database when it opens storage.

## Download the current release-candidate packages

The current verified workflow packages are attached to [Actions run 52281319999](https://github.com/enphiliaa223-hub/silber-security-toolkit/actions/runs/52281319999). Download the platform artifact, unpack GitHub's outer artifact archive, then verify and extract the package inside it. These are expiring CI artifacts, not permanent GitHub Release assets.

Available packages:

- Windows x86_64: `.zip`
- Linux x86_64 and ARM64: `.tar.gz`
- macOS Intel x86_64: `.tar.gz`

The latest macOS Apple Silicon package retry was cancelled before runner startup; use a source build for that target until a current artifact is available. See [Platform Support](PLATFORM_SUPPORT.md) for the distinction between CI and runtime verification.

On Linux, verify and extract a package with:

```text
sha256sum -c silber-<version>-<target>.tar.gz.sha256
tar -xzf silber-<version>-<target>.tar.gz
```

On macOS, use `shasum -a 256 -c` instead of `sha256sum -c`. On Windows PowerShell, compare the first field in the `.sha256` file with `(Get-FileHash .\silber-<version>-<target>.zip -Algorithm SHA256).Hash.ToLowerInvariant()` before extracting. Run the included binary from a terminal or place it on `PATH`.

## Build and install from a checkout

From the repository root:

```text
cargo build --release -p silber-cli --locked
cargo install --path crates/silber-cli --locked
```

The executable is `target/release/silber` on Unix-like systems and `target\release\silber.exe` on Windows. Cargo installs the `silber` executable into its configured binary directory; ensure that directory is on `PATH`.

### Windows

Install Rust stable and the Visual Studio C++ Build Tools, then run the build commands above from PowerShell or Windows Terminal. SILBER uses OS-standard local application-data paths; no Windows path is hard-coded into the database configuration.

### Linux

Install the prerequisites for the distribution, then run the build commands above. Linux x86_64 and ARM64 pass CI builds and tests; runtime behavior on individual distributions remains unverified.

### macOS

Install Rust stable and the Xcode command-line tools (`xcode-select --install`), then run the build commands above. macOS Intel passes CI builds and tests. Apple Silicon passed an earlier matrix run, but the latest package retry was cancelled before runner startup; neither architecture has a local runtime walkthrough.

### Android / Termux

Termux is an experimental, not runtime-verified target. On-device builds may require:

```text
pkg update
pkg install rust clang pkg-config libsqlite
cargo build --release -p silber-cli --locked
```

The Rust toolchain, Android ABI, SQLite build configuration, and terminal behavior can vary by device and Termux release. A successful cross-compile is not proof of on-device execution. Report build or runtime incompatibilities without disabling TLS, database validation, or safety bounds.

## Launch and update

Running `silber` opens the interactive menu. `silber tui` is an explicit equivalent. Use `silber --help` for the supported CLI commands.

To update a source install, update the checkout and reinstall:

```text
git pull --ff-only
cargo install --path crates/silber-cli --locked --force
```

Do not use `git pull` inside a locally modified checkout without first preserving or resolving those changes.

## Main menu and navigation

| Key | Action |
|---|---|
| `Up` / `Down` or `k` / `j` | Move through menu items and lists |
| `Enter` | Select or submit |
| `0`–`8` | Quick-select menu entries; `0` exits |
| `Esc` / `b` | Go back or cancel |
| `m` / `Tab` | Cycle experience mode on the main menu; in Settings, cycles the selected mode |
| `q` / `Ctrl+C` | Exit |

The menu's assessment tools require an explicitly scoped target. Their probes are bounded and read-only; only run them against systems you own or are authorized to assess. The Learning Lab is offline and uses synthetic examples.

The TUI honors the standard `NO_COLOR` environment variable and `TERM=dumb` by using terminal-default colors. If a terminal lacks cursor/key input support altogether, use the CLI commands instead.

## CLI reference

```text
silber status
silber system info
silber system audit
silber web scan https://authorized.example
silber network check 127.0.0.1 --ports 80,443
silber gather example.com --records A,AAAA,MX,NS,TXT,CNAME
silber assess example.com --profile web
silber history
silber history <assessment-id> --format json|markdown|html|csv
silber learn list
silber learn show dns-fundamentals
silber learn practice networking-basics
silber learn progress
silber serve --bind 127.0.0.1:8787
```

`silber serve` binds to loopback by default and rejects non-loopback binds. Do not expose it through a proxy or firewall without separately reviewing the API's security model.

## Local data

SILBER stores assessment history and Learning Lab progress in a per-user SQLite database selected through the OS-standard project directories. Set `SILBER_DATABASE_PATH` to an explicit path for testing or isolation. The database is local, is not encrypted by SILBER, and is not deleted by uninstalling the binary.

## Uninstall

For a Cargo install:

```text
cargo uninstall silber-cli
```

For a manually copied binary, remove that binary using the file manager or shell appropriate to the operating system. Decide separately whether to retain or remove the local database; it contains the user's assessment history and learning progress.

## Verify a source checkout

```text
cargo fmt --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
