# JP-DEFENSE core

Rust libraries and a command-line tool for encrypted files and folders.

- `protocol-core`: container/key formats, password rules and protocol composition.
- `crypto-native`: libsodium loading, native primitives and guarded memory.
- `safe-storage`: filesystem restrictions, safe publication and recovery records.
- `file-native`: files, folders, batches, verification and cancellation.
- `cli`: file encryption, decryption and key import. Folder/batch operations are library APIs; the CLI does not expose them.

The JP-DEFENSE project source is published without a project license. See [LICENSING.md](LICENSING.md) and [third-party notices](licenses/INDEX.md).

## Build

Verified environment: Windows 11 x64, local fixed NTFS, Rust/Cargo 1.99.1 with the `x86_64-pc-windows-gnu` host toolchain, GNU binutils and `rust-lld.exe` in `PATH`. The bundled libsodium 1.0.22 DLL requires the Microsoft Visual C++ v14 x64 runtime. Other environments have not been qualified.

Run inside `core/` with these tools configured in the current shell:

```powershell
cargo build --workspace --release --locked
```

Cargo obtains the exact dependencies from `Cargo.lock` if needed. No compiler or build cache is bundled. The CLI is `target/release/jenc-cli.exe`, or the corresponding path under your `CARGO_TARGET_DIR`.

## CLI

Command syntax:

```text
jenc-cli.exe encrypt ABSOLUTE_DLL SOURCE OUTPUT_DIR KEY_DIR [65536|262144]
jenc-cli.exe decrypt ABSOLUTE_DLL CONTAINER KEY OUTPUT_DIR [NEW_NAME]
jenc-cli.exe import-key ABSOLUTE_DLL KEY DESTINATION_DIR
```

Use the absolute path to `runtime/windows-x64/libsodium.dll`. Output directories must already exist. Encrypt/decrypt read exact UTF-8 password bytes from standard input until EOF. The caller must write those bytes and close standard input without adding a newline. Do not put real passwords in command arguments or shell history. Keep each container, its matching key and the password; all are required for decryption.

## Limits

Use supported local fixed NTFS paths. Network/removable paths and reparse points are restricted. Complete Windows paths must fit the existing 240 UTF-16 code-unit limit. Existing output is not replaced. A container and its key are not published as one filesystem transaction; keep independent backups. Recovery handling does not guarantee survival of physical power loss. Memory wiping has operating-system and allocation limits.

This directory contains production source and build resources. It has no application interface or separate test data.
