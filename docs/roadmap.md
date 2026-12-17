# Hermes-OTP Roadmap

This document outlines the planned development and architectural changes for Hermes-OTP.

## v1.2.0 (In progress)
*The "HOTP" release.*
- [x] **HOTP records:** Add counter-based RFC 4226 records alongside TOTP, with
  `--hotp`/`--counter` on `add` and `otpauth://hotp` import.
- [x] **`hotp` command:** Generate the next code and advance the counter
  atomically under the codex lock. `ls` stays read-only and never consumes
  counters.
- [x] **v4 codex header:** Bump the header only when HOTP records are present,
  so older binaries fail loudly instead of treating HOTP as TOTP.
- [x] **Closed-pipe safety:** Treat `BrokenPipe` on stdout as success so
  `ls -q | head -n 1`, `add`, and `import` never panic or abort.
- [x] **Safe secret intake:** `--password-file`/`--password-stdin`,
  `--new-password-file`, and `--code-stdin`, with bounded zeroizing reads and
  hidden prompts.
- [ ] **Clipboard support:** Add a copy flag to `ls`/`hotp` and a TUI binding
  (requires `arboard` or platform tools).

## v1.0.0 (Released)
*The "Performance & Ecosystem" release.*
- [x] **Master Vault Architecture (v3 format):**
  - *Why:* Currently, `ls` runs Argon2 for *every* record, causing a 1-2 second delay on large vaults.
  - *How:* Switch to a single randomly generated "Vault Key" that encrypts all records (using fast XChaCha20). The Vault Key itself is encrypted by the Master Password (via Argon2). Argon2 only runs once per command, making `ls` instant.
- [ ] **Publish to crates.io:** Allow users to install via `cargo install hermes-otp`.
- [x] **Shell Completions:** Add `clap_complete` to generate autocompletion scripts for Bash, Zsh, and Fish.

## v0.9.0 (Released)
*The "Cleanup" release.*
- [x] **Drop `magic-crypt` entirely:** Remove the insecure dependency and all legacy decryption logic.
- [x] **Remove `migrate` command:** It is no longer needed once v1 is dropped.
- [x] **Hard-fail on v1 records:** If a user skips v0.8.0, they will get a clear error instructing them to run v0.8.0 first to rescue their data.

## Backlog / Nice to Have
- [ ] **`pass` Compatibility:** Add an import format specifically for `pass-otp` (`pass insert`).
- [ ] **TUI Bindings:** Copy the currently selected OTP and search/select within
  the live view.
- [ ] **Import adapters:** Aegis, andOTP, 2FAS, and QR image import.
- [ ] **`doctor`/`info` command:** Inspect vault health and configuration.

---
*Last updated: December 2026*
