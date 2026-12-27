<div align="center">

# Hermes-OTP

**A TOTP and HOTP manager for your terminal and your pipelines.**

[![CI](https://github.com/riccione/hermes-otp/actions/workflows/ci.yml/badge.svg)](https://github.com/riccione/hermes-otp/actions)
[![Release](https://img.shields.io/github/v/release/riccione/hermes-otp)](https://github.com/riccione/hermes-otp/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

Most OTP managers are either graphical vaults or throwaway shell scripts.
**Hermes-OTP** is a single, lightweight binary that is comfortable as a daily
driver and well behaved in your CI/CD pipelines.

No runtime, no background daemon, no fragile wrapper.

## Demo

```console
$ printf '%s' "$OTP_SECRET" | hermes-otp add github --code-stdin
Record saved.
621555

$ hermes-otp ls
Alias           | OTP        | Rem
----------------|------------|-----
github          | 621555     | 22s  [##############......]
aws             | 448915     | 22s  [##############......]
Press any key to exit

$ hermes-otp ls -q github
621555
```

The live view refreshes once a second. When the table fits the terminal it
updates in place and exits on any keypress. Taller tables open a pager:
`Up`/`Down`, `PgUp`/`PgDn`, and `Home`/`End` scroll, `q` quits, and the codes
keep refreshing. `-q` skips the countdown bar and the prompt, so it is safe to
pipe.

## Why Hermes-OTP?

- **Script-first:** native JSON output, clean stdout/stderr separation, and
  standard exit codes.
- **Full RFC 4226 and RFC 6238 support:** TOTP and counter-based HOTP records
  with SHA-1, SHA-256 and SHA-512, custom digits (6–8), and TOTP periods
  (1–300 s), added directly or imported.
- **Encrypted at rest:** records share a random vault key (XChaCha20-Poly1305)
  wrapped with Argon2id; on Unix the codex is `0600` and its directory is
  `0700` (Windows relies on inherited NTFS ACLs).
- **Single ~1 MB binary:** no runtime, no interpreter, no GPG dependency.
- **Live when you want it, quiet when you don't:** an auto-refreshing view for
  humans and a strict non-interactive mode for machines.

### How it compares

| Feature | hermes-otp | oathtool | totp-cli | dotp | pass-otp |
|---|---|---|---|---|---|
| Encrypted storage | Yes (XChaCha20-Poly1305) | No | Yes (age) | Yes (Fernet) | Yes (GPG) |
| **JSON output** | **Yes** | No | No | No | No |
| **`otpauth://` import** | **Yes** | No | No (YAML only) | Yes | Yes |
| **Custom algorithm/digits/period** | **Yes** | Yes (per call) | digits only | — | — |
| Single binary | Yes (~1 MB) | Yes | Yes (Go) | No (Python) | No (Shell) |
| Fuzzy search | Yes | No | No | Yes | No |

*Based on each project's published documentation, October 2026. `oathtool` is
stateless and does not manage a vault of secrets.*

## Install

For Linux, we provide two builds:
* **`linux-musl-x86_64` (Recommended):** Fully static. Runs on any distro (Ubuntu, Alpine, CentOS, Docker) with zero dependencies.
* **`linux-x86_64`:** Dynamically linked against `glibc`. Best for standard desktop Linux environments.

**Linux (musl-x86_64):**

```sh
curl -LO https://github.com/riccione/hermes-otp/releases/latest/download/hermes-otp_linux-musl-x86_64
chmod +x hermes-otp_linux-musl-x86_64
sudo mv hermes-otp_linux-musl-x86_64 /usr/local/bin/hermes-otp
```

**Linux (x86_64):**

```sh
curl -LO https://github.com/riccione/hermes-otp/releases/latest/download/hermes-otp_linux-x86_64
chmod +x hermes-otp_linux-x86_64
sudo mv hermes-otp_linux-x86_64 /usr/local/bin/hermes-otp
```

**macOS:**

```sh
# Apple Silicon
curl -LO https://github.com/riccione/hermes-otp/releases/latest/download/hermes-otp_macos-arm64
chmod +x hermes-otp_macos-arm64
sudo mv hermes-otp_macos-arm64 /usr/local/bin/hermes-otp

# Intel
curl -LO https://github.com/riccione/hermes-otp/releases/latest/download/hermes-otp_macos-x86_64
chmod +x hermes-otp_macos-x86_64
sudo mv hermes-otp_macos-x86_64 /usr/local/bin/hermes-otp
```

**Windows:** download `hermes-otp_win-x86_64.exe` from the
[releases page](https://github.com/riccione/hermes-otp/releases) and put it on
your `PATH`.

Every release also publishes `SHA256SUMS`.

**With Cargo:**

```sh
cargo install --git https://github.com/riccione/hermes-otp
```

**From source** (Rust 1.97.1+):

```sh
git clone https://github.com/riccione/hermes-otp
cd hermes-otp
cargo build --release
```

### Shell completions

`completions` prints a completion script for `bash`, `zsh`, `fish`, `elvish`,
or `powershell` on stdout:

```sh
# Bash
hermes-otp completions bash > ~/.local/share/bash-completion/completions/hermes-otp

# Zsh (keep ~/.zfunc on $fpath)
hermes-otp completions zsh > ~/.zfunc/_hermes-otp

# Fish
hermes-otp completions fish > ~/.config/fish/completions/hermes-otp.fish
```

Restart the shell, or source the generated file, to pick them up.

## Quick Start

```sh
# Standard record: SHA-1, 6 digits, 30 second step (the defaults)
printf '%s' "$OTP_SECRET" | hermes-otp add github --code-stdin

# Custom record: SHA-256, 8 digits, 60 second step
printf '%s' "$OTP_SECRET" | hermes-otp add enterprise --code-stdin \
  --algorithm sha256 --digits 8 --period 60

# Import an otpauth:// URI (the URI carries its own parameters)
printf '%s' "$OTPAUTH_URI" | hermes-otp add --code-stdin

# HOTP record starting at counter 0 (or import an otpauth://hotp URI)
printf '%s' "$OTP_SECRET" | hermes-otp add bank --code-stdin --hotp --counter 0

# Generate the next HOTP code and advance its counter
hermes-otp hotp bank
```

Inline `-c/--code` and `--otpauth` remain supported for compatibility, but put
the secret or URI in argv and shell history; prefer `--code-stdin` or
`--import` for new scripts.

`ls` lists HOTP records with their stored counter but never advances it.
`hotp` consumes exactly one counter per invocation and snapshots the previous
codex to `codex.bak` before advancing; use `update <ALIAS> --counter <N>` to
resync one. Plaintext/legacy HOTP records can update their counter without a
password; encrypted records still verify the vault password before changing it.

## Scripting & Automation

Hermes-OTP is designed not to break your scripts. A downstream reader that
closes the pipe early (for example `hermes-otp ls -q | head -n 1`) is treated
as success: Hermes-OTP stops writing and exits `0` instead of panicking with a
broken pipe.

**A bare code:**

```sh
# TOTP: time-based code
OTP=$(hermes-otp ls -q github)
curl -H "X-OTP: $OTP" https://api.example.com

# HOTP: consumes the next counter
OTP=$(hermes-otp hotp bank -q)
curl -H "X-OTP: $OTP" https://api.example.com
```

**Structured data:**

```sh
# A single alias returns one JSON object
hermes-otp ls -q -f json github | jq -r .otp

# Listing everything returns an array; HOTP rows have a null otp and a counter
hermes-otp ls -q -f json | jq -r '.[] | select(.type == "totp") | .otp'

# HOTP generation returns the consumed counter and the next one
hermes-otp hotp bank -f json | jq '{otp, counter, next_counter}'
```

**Passwords and secrets in CI** — never pass them on the command line. Prefer
a user-only password file (`0600` on Unix; restricted ACL on Windows), stdin,
or the environment variable:

```sh
# Password file (keep the file mode 0600 on Unix)
hermes-otp ls -q github --password-file /run/secrets/hermes-otp

# Pipe the password to stdin
printf '%s' "$VAULT_PASSWORD" | hermes-otp ls -q github --password-stdin

# Add a record without putting the secret in argv
printf '%s' "$OTP_SECRET" | hermes-otp add github --code-stdin \
  --password-file /run/secrets/hermes-otp
```

For password file and stdin inputs, a single trailing `\n` or `\r\n` is
removed; all other whitespace is preserved and significant. The same applies
to `--code-stdin`. On Unix, password-file flags warn on stderr when the file is
accessible by group or others (any mode looser than `0600`), but still work so
sealed `/run/secrets` mounts remain usable; run `chmod 600` where possible.
Windows ACLs are not inspected by this warning. The environment variable
remains supported:

```yaml
- run: echo "OTP=$(hermes-otp ls -q github)" >> "$GITHUB_OUTPUT"
  env:
    HERMES_OTP_PASSWORD: ${{ secrets.VAULT_PASSWORD }}
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — every requested record produced a code. |
| `1` | Total failure — wrong password, missing record, IO error. |
| `2` | Usage error — a bad flag or argument. |
| `3` | Partial success — some records produced a code, some did not. |

Exit code `3` exists because individual records can still fail (a tampered
secret, an invalid Base32 payload, or unsupported parameters); the process
tells you that the output is incomplete rather than silently giving you a
half-empty result.

## Security

We believe in being honest about cryptography.

- **Authenticated encryption:** records and the vault key use
  **XChaCha20-Poly1305**, so tampered data is rejected instead of silently
  decrypting to garbage.
- **Memory-hard key derivation:** the vault key is wrapped with **Argon2id**
  (19 MiB, 2 iterations, fresh 16-byte salt), so the master password is
  stretched only once per command.
- **Single vault key:** records share a random 32-byte key and use fast
  XChaCha20, so `ls` no longer runs Argon2 for every record.
- **Alias binding:** each ciphertext is bound to its alias as associated data,
  so records cannot be swapped inside a vault.
- **File permissions (Unix):** on Unix, the codex, backups, exports, and lock
  file are `0600`; the app's config directory is `0700`. Atomic writes create a
  `0600` temporary file and rename it into place without post-rename path
  chmods.
- **Windows permissions:** Windows binaries rely on inherited NTFS ACLs and do
  not explicitly re-ACL files to owner-only. Keep the codex in the user profile
  (`%APPDATA%\hermes-otp` default) or restrict custom `--path` locations with
  `icacls`.
- **Update protection:** changing a record verifies the password *before*
  anything is written, so a typo cannot re-key or corrupt the file.
- **Password rotation:** `passwd` generates a fresh vault key and atomically
  re-encrypts all encrypted records, so the old key cannot decrypt records
  written after rotation.
- **Passwords are never stored:** resolution order is `--password`,
  `--password-file`, or `--password-stdin` → `HERMES_OTP_PASSWORD` → hidden
  interactive prompt. Explicit prompt input is not echoed.
- **Safe secret intake:** password and `--code-stdin` reads are bounded and
  rejected on invalid UTF-8 or oversized input; `--code-stdin` keeps OTP
  secrets and `otpauth://` URIs out of argv and shell history.
- **Memory wiping (best effort):** vault keys, Argon2-derived key material, and
  app-owned secret buffers are zeroized when dropped. This includes resolved
  passwords, stdin/file secrets, decrypted/plaintext record secrets, normalized
  Base32 secrets, and URI/batch/import buffers. Copies outside app control —
  shell history and argv, environment variables, swap/core dumps, and
  third-party parser/crypto internals — cannot be guaranteed to be wiped.
  Prefer `--password-file`, `--password-stdin`, and `--code-stdin` when this
  matters.

### Concurrency

Mutating commands hold an advisory exclusive lock on `<codex>.lock` for the
whole read-modify-write, so parallel scripts cannot lose records. The lock file
is empty, never contains secrets, and stays next to the codex; the OS releases
a crashed process's lock. A symlink or non-regular lock path is rejected rather
than followed. The lock is advisory, so only cooperating `hermes-otp` processes
are serialized.

### Upgrading old vaults

**v1 (before 0.8.0):** the `magic-crypt` AES-CBC format (RUSTSEC-2024-0430) was
removed in v0.9.0. Install v0.8.x, run `ls` once so every record is rewritten
as v2, then upgrade. There is no fallback decryptor anymore.

**v2 (0.8.x–0.9.x):** v1.0 stores records under a single random vault key,
wrapped with the master password and kept in the first line of the codex.
Older vaults are migrated the first time a command needs the key:

```sh
hermes-otp ls
```

Migration rewrites every record as `v3$…` and snapshots the original vault to
`codex.pre-v3.bak` (mode `0600` on Unix). It uses the one password supplied on that
command, so every encrypted record must already share it; if they do not, the
command fails and **nothing is changed**, listing the records that need
attention. Set matching passwords with v0.9.x first:

```sh
# v0.9.x: one password per record
# (historical v0.9.x syntax required inline password flags)
hermes-otp passwd github --password "$OLD" --new-password "$NEW"
```

**v3 (1.0.x–1.1.x):** HOTP support writes the codex header as version `4` the
first time an HOTP record is added. Only the header changes; record ciphertexts
are not rewritten, and the routine `codex.bak` holds the pre-upgrade file.
Older binaries refuse a v4 file instead of silently generating TOTP codes for
HOTP records. TOTP-only vaults stay on v3.

**Password and secret whitespace semantics:**

- Inline `--password` and `--new-password` values are used **exactly as
  provided**, including leading and trailing whitespace.
- Password files and stdin inputs remove a single trailing `\n` or `\r\n`
  (matching Enter at a hidden prompt). All other whitespace, including leading
  and trailing spaces and additional line endings, is preserved and
  significant.
- Hidden interactive prompts end at Enter and do not include a trailing
  newline.
- `--code-stdin` removes one trailing line ending before Base32 or
  `otpauth://` normalization.

### Limitations to know

- **One master password per vault:** per-record passwords were removed, so a
  compromised master password exposes every encrypted record in the vault.
- **HOTP counters move:** every `hotp` invocation consumes one counter. `ls`
  never advances them, but generating a code you do not use still burns it.
  Multiple devices sharing one vault can drift; resync with
  `update <ALIAS> --counter <N>`.

<details>
<summary>Command reference</summary>

### Commands

| Command | Description |
|---|---|
| `add <ALIAS> -c <CODE>` | Add a record (Base32 secret or `otpauth://` URI); `--hotp` for HOTP. |
| `add --otpauth <URI>` | Add from an `otpauth://` TOTP or HOTP URI. |
| `add --import <FILE>` | Batch import URIs, one per line. |
| `update <ALIAS> -c <CODE>` | Replace a record's secret after verifying its password. |
| `update <ALIAS> --counter <N>` | Reset an HOTP record's counter. |
| `hotp <ALIAS>` | Generate the next HOTP code and advance its counter. |
| `passwd` | Change the vault master password. |
| `encrypt` | Encrypt all legacy plaintext records under the vault key. |
| `remove <ALIAS>` | Remove a record. |
| `rename <OLD> <NEW>` | Rename an alias (`--password` for encrypted records). |
| `ls [ALIAS]` | List codes; a partial match filters, `--exact` is case-sensitive. HOTP rows show their counter. |
| `config` | Show the codex path. |
| `completions <SHELL>` | Print a completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`). |
| `export -o <FILE>` | Export records (v3/v4 vaults include the wrapped key). |
| `import <FILE>` | Import records; `--password*` for source vault envelopes, `--destination-password*` for a different destination vault password. |

### Flags

Placeholder syntax such as `-c <CODE>` and `--otpauth <URI>` is shown for
reference. In real scripts, supply secrets and URIs through `--code-stdin` or
files to keep them out of argv and shell history.

| Flag | Description |
|---|---|
| `-c, --code` | Base32 secret, or an `otpauth://` URI (optional for `update --counter`). |
| `--code-stdin` | Read the secret or `otpauth://` URI from stdin (`add`, `update`). |
| `-a, --algorithm` | `sha1` (default), `sha256`, `sha512`. |
| `-d, --digits` | 6–8 digits (default `6`). |
| `-t, --period` | TOTP time step, 1–300 seconds (default `30`). |
| `--hotp` | Create an HOTP (counter-based) record. |
| `--counter` | Initial or reset HOTP counter. |
| `-p, --path` | Custom path to the codex file. |
| `--password` | Password on the command line (leaks into shell history). |
| `--password-file <FILE>` | Read the password from a file. |
| `--password-stdin` | Read the password from stdin. |
| `--destination-password` | Destination vault password for `import` (leaks into shell history). |
| `--destination-password-file <FILE>` | Read the destination vault password for `import` from a file. |
| `--destination-password-stdin` | Read the destination vault password for `import` from stdin. |
| `--new-password` | New master password for `passwd` (leaks into shell history). |
| `--new-password-file <FILE>` | Read the new master password for `passwd` from a file. |
| `-q, --quiet` | Plain output for scripts: no countdown bar or prompt. |
| `-e, --exact` | Exact, case-sensitive alias match for `ls`. |
| `-z, --fuzzy` | Fuzzy search across aliases. |
| `-f, --format` | `table` (default) or `json`. |

New and updated secrets are always encrypted. Existing plaintext records remain
readable and exportable, and `import` still accepts them; run
`hermes-otp encrypt` to upgrade all plaintext records in a codex under the
vault key.

### Environment variables

| Variable | Purpose |
|---|---|
| `HERMES_OTP_PASSWORD` | Password used to encrypt and decrypt secrets. |
| `HERMES_OTP_PATH` | Path to the codex file. |
| `HERMES_OTP_MAX_INPUT_BYTES` | Maximum size in bytes for codex reads and JSON import input (default `67108864`, 64 MiB). Must be a positive integer. |

`--path` overrides `HERMES_OTP_PATH`; both override the default
`~/.config/hermes-otp/codex`. Explicit password flags override
`HERMES_OTP_PASSWORD`, and the password sources are mutually exclusive.
For `import`, `--password*` supplies the imported envelope password and
`--destination-password*` supplies the destination vault password; if no
destination flags are given, the source password is reused for backward
compatibility.

### Copy a code to the clipboard

```sh
# TOTP (Wayland, X11, macOS)
hermes-otp ls -q github | wl-copy
hermes-otp ls -q github | xclip -selection clipboard
hermes-otp ls -q github | pbcopy

# HOTP: this consumes the next counter
hermes-otp hotp bank -q | wl-copy
```

### Import and export

```sh
# Single URI (read from stdin to keep the secret out of argv and shell history)
printf '%s' "$OTPAUTH_URI" | hermes-otp add --code-stdin

# HOTP URI (counter is mandatory)
printf '%s' "$OTPAUTH_HOTP_URI" | hermes-otp add --code-stdin

# Batch: one URI per line, blank lines ignored, duplicate aliases rejected
hermes-otp add --import uris.txt

# JSON backup and restore
hermes-otp export -o backup.json
hermes-otp import backup.json --password-file /run/secrets/hermes-otp

# Restore an old backup into a vault with a different master password
hermes-otp import backup.json \
  --password-file /run/secrets/old-vault \
  --destination-password-file /run/secrets/new-vault
```

A plaintext-only vault exports as an array of records. An encrypted vault
exports an envelope that carries the wrapped key, so it stays encrypted. The
envelope is version `3` for TOTP-only vaults and version `4` once an HOTP
record is present:

```json
{
  "version": 4,
  "vault": "v3w$…",
  "records": [
    {
      "alias": "Bank:alice",
      "secret": "v3$…",
      "is_unencrypted": false,
      "algorithm": "sha1",
      "digits": 6,
      "period": 30,
      "type": "hotp",
      "counter": 7,
      "created_at": 1724110000
    }
  ]
}
```

`type` defaults to `totp` and `counter` to `0` when reading older exports.
Importing an envelope unwraps the source vault with `--password*`, unlocks or
creates the destination vault with `--destination-password*`, then re-encrypts
every encrypted imported record under the destination key. If destination
flags are omitted, the source password is reused for backward compatibility.
`--password-stdin` and `--destination-password-stdin` cannot be combined because
both consume stdin. Array imports accept plaintext records only; encrypted
records are rejected and must be imported as a vault envelope.

Imported records are validated before anything is written. `algorithm` must be
`sha1`, `sha256`, or `sha512` (stored lowercase), `digits` must be 6–8, `period`
must be 1–300 seconds, and plaintext secrets must be valid Base32 (stored
uppercase and unpadded). Any invalid record aborts the whole import.

Array imports remain plaintext until upgraded with `hermes-otp encrypt`.

Codex reads and JSON import inputs are bounded by
`HERMES_OTP_MAX_INPUT_BYTES` (default 64 MiB) so accidental oversized files
fail cleanly instead of exhausting memory. Input parsing and export
serialization are streamed; imports still hold validated and decrypted records
in memory until the atomic write, so raise the limit only when enough memory is
available.

### Change the master password

```sh
# Interactive prompts (current, then new twice)
hermes-otp passwd

# Non-interactive
hermes-otp passwd \
  --password-file /run/secrets/old-vault \
  --new-password-file /run/secrets/new-vault
```

`passwd` generates a fresh vault key, decrypts and re-encrypts every encrypted
record under it, wraps the new key with the new password, and writes the vault
atomically after taking the routine `codex.bak` snapshot. Plaintext records are
left as plaintext (run `encrypt` to upgrade them), and rotation time grows with
the number of encrypted records.

Old backups and exports (`codex.bak`, `codex.pre-v3.bak`, and exported JSON
envelopes) still contain the previous wrapped key and remain decryptable with
the old password. Remove or protect those copies if the old password was
compromised.

### Encrypt legacy plaintext records

```sh
# Upgrade every plaintext record in the codex under the vault key
hermes-otp encrypt --password-file /run/secrets/hermes-otp
```

`encrypt` validates and normalizes every plaintext record before writing,
encrypts them atomically under a new or existing vault key, and leaves already
encrypted records untouched. For a plaintext-only codex it creates a vault
header; records remain in order and HOTP counters/profile are preserved. The
command is a no-op when no plaintext records exist.

The routine `codex.bak` snapshot, any `codex.pre-v3.bak`, exported JSON files,
and plaintext import files may still contain the old plaintext secret material
after encryption; remove or protect those copies separately if plaintext
cleanup is required.

</details>

## Development

```sh
cargo build --release
cargo test
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Contributions are welcome — open an issue or a pull request.

## License

MIT — see [LICENSE](LICENSE).
