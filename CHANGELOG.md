## [1.3.0] - 2026-12-27

### Bug Fixes

- *(passwd)* Rotate vault key and re-encrypt records
- *(import)* Validate and normalize imported records
- *(update)* Resolve password only when needed
- *(cli)* Warn on insecure password file permissions
- *(security)* Reject symlink lock files and avoid post-rename chmod
- *(hotp)* Create routine backup before advancing counter
- *(io)* Bound codex and JSON import inputs

### Documentation

- Document vault key rotation and backup caveat
- Clarify best-effort secret zeroization
- Document destination password options for import
- Document import record validation
- Document bulk plaintext encryption
- Note passwordless plaintext HOTP counter updates
- Document password file permission warnings
- Document hardened lock and atomic write handling
- Qualify file permission guarantees as Unix-only
- Note hotp routine backup behavior
- Use safe secret intake in examples
- Document configurable input size limit

### Features

- *(import)* Support separate destination vault passwords
- *(cli)* Add encrypt command for legacy plaintext records

### Refactor

- *(security)* Zeroize decrypted and normalized secrets
- *(security)* Wipe record secrets with zeroizing storage
- *(security)* Avoid secret copies in import and export
## [1.2.0] - 2026-12-17

### Bug Fixes

- *(output)* Add panic-free stdout and stderr helpers
- *(render)* Tolerate closed pipes in table and JSON output
- *(add)* Tolerate closed pipes when saving records
- *(records)* Tolerate closed pipes in record mutations
- *(transfer)* Tolerate closed pipes in export and import
- *(vault)* Tolerate closed pipes when changing the password
- *(hotp)* Tolerate closed pipes when generating codes
- *(add)* Reject duplicate aliases in batch imports
- *(import)* Reject encrypted records in JSON arrays
- *(backup)* Write snapshots atomically without following symlinks
- *(passwd)* Clarify missing new password prompt errors

### Documentation

- Document HOTP support
- Document closed-pipe handling
- Note duplicate alias rejection for batch imports
- Document plaintext-only array imports
- Document safe password and secret intake

### Features

- *(otp)* Add RFC 4226 HOTP generation
- *(hotp)* Add counter-based records and the hotp command
- *(ls)* List HOTP counters without advancing them
- *(cli)* Add safe password input sources
- *(cli)* Read OTP secrets from stdin

### Miscellaneous Tasks

- *(lint)* Deny panic-prone print macros
- Release hermes-otp version 1.2.0

### Testing

- *(hotp)* Cover counter advance and round trips
- *(output)* Cover commands with a closed stdout
## [1.1.0] - 2026-12-02

### Bug Fixes

- *(ui)* Join key reader threads
- *(cli)* Render command errors with a single prefix
- *(cli)* Describe ls --unencrypt accurately
- *(cli)* Simplify the config path check

### Documentation

- *(readme)* Document best-effort zeroization
- Describe the render and UI layers
- *(readme)* Clarify --unencrypt per command
- *(readme)* Drop ls --unencrypt
- *(readme)* Remove the add/update plaintext flag

### Features

- *(crypto)* Zeroize vault keys and derived key material
- *(cmd)* Zeroize resolved passwords

### Miscellaneous Tasks

- Release hermes-otp version 1.1.0

### Performance

- *(cmd)* Detect import duplicates in linear time
- *(render)* Compute each OTP once per render

### Refactor

- *(file)* Stream codex writes through the atomic writer
- *(export)* Stream pretty JSON through the atomic writer
- *(vault)* Extract unlock and password resolution
- *(vault)* Share the password resolution helper
- *(models)* Drop unused Record Display impl
- *(file)* Remove the file_exists wrapper
- *(errors)* Implement Display and Error for error types
- Stringify errors via Display
- *(args)* Take Algorithm by value
- *(otpauth)* Replace the OtpAuth unit struct with free functions
- *(args)* Make config a unit subcommand variant
- *(cmd)* Move cmd into a module directory
- *(cmd)* Split commands by area
- *(cli)* [**breaking**] Drop obsolete ls --unencrypt
- *(cli)* [**breaking**] Always encrypt add and update

### Testing

- Cover duplicate aliases in import files
- *(cli)* Assert the exact error prefix
- *(cli)* Pin the per-command --unencrypt help
- *(cli)* Cover the config command
- Extract shared CLI test helpers
- Split the CLI suite by command area
## [1.0.3] - 2026-11-30

### Bug Fixes

- *(cmd)* Handle JSON output errors instead of panicking
- *(otpauth)* Validate and normalize URI secrets
- *(file)* Harden atomic writes against planted temp files
- *(file)* Fsync the directory after rename
- *(ui)* Page tall tables instead of freezing the counters

### Documentation

- *(readme)* Document the tall-table pager

### Miscellaneous Tasks

- Release hermes-otp version 1.0.3

### Performance

- *(otp)* Match OTP algorithms without allocating
- *(cmd)* Avoid cloning a record when adding
- *(cmd)* Match aliases without allocating

### Refactor

- *(otp)* Centralize Base32 secret normalization
- *(render)* Extract table and JSON rendering from cmd

### Testing

- Cover ls JSON with a closed pipe
- Cover URI secret validation
- Cover case-insensitive alias matching
- Cover failed remove keeping the backup
## [1.0.2] - 2026-11-27

### Bug Fixes

- *(file)* Serialize codex writes with an advisory lock
- *(file)* Reject malformed codex records
- *(export)* Write exports atomically with 0600
- *(ui)* Never panic when restoring the terminal
- *(models)* Default created_at on a pre-epoch clock
- *(file)* Return an error when no config directory is available

### Documentation

- *(readme)* Document the codex write lock

### Miscellaneous Tasks

- Release hermes-otp version 1.0.2

### Refactor

- *(cmd)* Make the batch vault key the single source of truth

### Testing

- Cover concurrent codex writes
- Cover malformed codex records
- Cover export permissions when overwriting
- Cover batch import with and without encryption
## [1.0.1] - 2026-11-25

### Miscellaneous Tasks

- Update dependencies in lock file
- Release hermes-otp version 1.0.1
## [1.0.0] - 2026-11-25

### Documentation

- *(readme)* Add installation snippet for linux musl binary
- *(readme)* Document the v3 vault format
- *(readme)* Document shell completions

### Features

- [**breaking**] Encrypt records with a single vault key
- *(cli)* Add shell completions command

### Miscellaneous Tasks

- Release hermes-otp version 1.0.0
- *(cargo)* Update crate description and add crates.io metadata

### Other

- *(release)* Enable panic = "abort" and single codegen unit

### Performance

- *(update)* Reuse the unlocked vault key

### Refactor

- *(file)* Model the codex as a vault plus records

### Testing

- Cover v3 migration and master password rotation
- Cover shell completion scripts
## [0.9.0] - 2026-11-09

### Bug Fixes

- *(ci)* Update reusable release workflow reference (#112)

### Documentation

- Add roadmap
- Document the removal of the legacy v1 format

### Miscellaneous Tasks

- Add GitHub issue templates for bug reports and feature requests
- Bump riccione/github-workflows/.github/workflows/rust-relese.yml
- Grant OIDC token permission for release signing
- Update reusable release workflow reference (composite checksum sign action) (#111)
- Release hermes-otp version 0.9.0
- *(release)* Enable musl build for hermes-otp

### Other

- Remove the magic-crypt dependency #113

### Refactor

- [**breaking**] Drop the legacy v1 decryption pathway #114 #115
## [0.8.0] - 2026-10-22

### Bug Fixes

- *(ls)* Make --exact flag case-sensitive
- *(cmd)* Exit non-zero when a code cannot be produced
- *(cmd)* Verify password before update replaces a secret
- *(cmd)* Verify the record password before update replaces it

### Documentation

- Clarify --exact flag is case-sensitive
- *(ls)* Add help message for --exact flag
- *(ls)* Add short and long help for --quiet flag
- Update README for --quiet flag description
- *(readme)* Document independent record encryption
- *(readme)* Document file permissions
- *(readme)* Document single-object vs array JSON output
- *(readme)* Document supported otpauth parameters
- *(readme)* Document add parameter flags
- Rewrite README for launch
- *(readme)* Document the new encryption and migration
- *(readme)* Document the passwd command

### Features

- *(file)* Restrict codex, backup and export to the owner
- *(ls)* Emit a JSON object for a single alias match
- *(otp)* Honor per-record algorithm, digits and period
- *(otpauth)* Validate algorithm, digits and period on import
- *(cli)* Add --algorithm, --digits and --period to add
- *(crypto)* Replace magic-crypt with Argon2id + XChaCha20-Poly1305
- *(cli)* Add passwd command for per-record password rotation

### Miscellaneous Tasks

- Add pull request template
- Add musl target to rust-toolchain and bump release workflow
- Release hermes-otp version 0.8.0

### Refactor

- *(otpauth)* Reuse the shared parameter validator

### Testing

- Add exit-code and update-verification tests
- Add update password verification tests
- Assert codex, backup and export permissions
- Cover single-object and multi-match JSON shapes
- Cover RFC 6238 vectors and import validation
- Cover custom add parameters and update preservation
- Cover v2 crypto and transparent legacy migration
- Cover passwd rotation and edge cases
## [0.7.2] - 2026-10-02

### Miscellaneous Tasks

- *(ci)* Update reusable release workflow
- *(ci)* Pin release workflow to merged version
- Release hermes-otp version 0.7.2
## [0.7.1] - 2026-10-02

### Miscellaneous Tasks

- Update version of reusable release workflow
- Pin Rust toolchain version
- Pin Rust toolchain and components (#88)
- *(release)* Configure cargo-release for manual tagging and changelog generation
- Update reusable workflows to latest commit
- Release hermes-otp version 0.7.1
## [0.7.0] - 2026-08-20

### Documentation

- Improve README with badges, pipeline examples, and fixes (#77)
- Update README and help text for hermes-otp rename
- Document otpauth import feature
- Document fuzzy search feature
- Document export and import commands

### Features

- *(deps)* Add url and urlencoding for otpauth parsing
- *(models)* Add digits and period fields to Record
- *(otpauth)* Add otpauth:// URI parsing module
- *(cli)* Add --otpauth and --import options to add command
- *(deps)* Add nucleo-matcher for fuzzy search
- *(ls)* Add --fuzzy flag with score-based matching
- *(cli)* Add export and import subcommands
- *(cmd)* Implement JSON export and import

### Miscellaneous Tasks

- Add GitHub Actions workflow with caching
- Apply cargo fmt code formatting
- Remove clippy and tests from release workflow
- Upgrade actions/checkout to v7
- Migrate to reusable Rust workflow via commit SHA
- Fix release workflow
- Initialize changelog and release configuration
- Add pre-commit hook for Rust code quality checks

### Refactor

- Remove migrate command and legacy format support
- Update tests and docs for legacy removal
- Rename package and binary to hermes-otp
- Rename env vars and config path to hermes-otp

### Testing

- Update fail_add_missing_args for new add command behavior
- Add export/import integration tests
## [0.6.0] - 2026-06-01

### Bug Fixes

- *(cmd)* Handle non-TTY password prompt gracefully
- *(cmd)* Handle serialization errors properly
- *(ui)* Handle terminal read_key error gracefully
- *(ui)* Prevent infinite loop when input channel disconnects
- *(ui)* Replace f64::INFINITY cast with usize::MAX

### Miscellaneous Tasks

- Format source code with cargo fmt
- Apply clippy suggestions for paths, closures, and casts
- Upgrade project to Rust 2024 edition

### Other

- Version to 0.6.0

### Refactor

- *(cmd)* Use idiomatic combinators for password resolution
- *(ui)* Simplify thread signaling with mpsc channel
- Add clippy check to release workflow

### Testing

- Remove needless array borrows in CLI integration tests
## [0.5.0] - 2026-05-20

### Miscellaneous Tasks

- Update dependencies
- Bump version to 0.5.0
- Synchronize Cargo.lock with Cargo.toml
## [0.4.1] - 2026-02-09

### Bug Fixes

- Update app version by refreshing Cargo.lock

### Miscellaneous Tasks

- *(release)* Bump version to v0.4.0
- *(release)* Bump version to v0.4.1
## [0.4.0] - 2026-02-05

### Bug Fixes

- *(migrate)* Add legacy bypass for migration command
- *(list)* Fixed single-value print for pipelining
- *(tests)* Added -q flag for rename test
- *(tests)* Added -q flag for migration test
- *(tests)* Removed -q flag from migration test

### Documentation

- *(readme)* Update used crates

### Features

- Initial implementation of live OTP list
- "Press any key to exit" prompt for live OTP list
- Safe exits for live OTP list
- Make alias a positional argument for the ls command
- Make alias a positional argument for all commands
- [**breaking**] Deprecate legacy format and require migration
- *(ls)* Add exact match filtering with --exact flag

### Miscellaneous Tasks

- Remove unused code

### Other

- Remove unused rand crate

### Refactor

- *(io)* Use stream deserialization to fix missing newline bug #53 #54
- Update alias_exists to use robust codex reader
- Improve file write safety and consistency

### Testing

- Remove deprecated code, update tests to use alias as positional arg
- Add migration and legacy format tests
- Verify robust parsing of mashed JSON records
## [0.3.1] - 2026-01-15

### Miscellaneous Tasks

- *(release)* Bump version to v0.3.1

### Other

- Removed trimming of data before being appended to codex, since it resulted in the data to be all written into the first line making ls not work
- Fix first write to codex
## [0.3.0] - 2026-01-11

### Bug Fixes

- *(cmd)* Implement lazy password prompting in 'ls' command
- *(add)* Use sanitized secret for final OTP generation
- *(ls)* Exit with error code when alias is not found

### Documentation

- Add warning message for password arg
- Update README
- Add  flag description

### Features

- Add serde dependencies and Record data struct #17
- Add constructor logic and timestamp generation for Record #17
- Migrate storage to JSON with legacy backward compatibility
- *(cmd)* Add migrate command to convert legacy data to JSON #17
- Implement automatic routine backups for write operations #19
- *(ls)* Add `--format json` flag for machine-readable output #21
- *(ls)* Add time-remaining to table and JSON outputs #28
- *(cmd)* Add rename subcommand to update record aliases #22
- *(cli)* Add global `--path` flag for custom codex locations #30
- *(ls)* Add system time diagnostic to help debug clock drift #33
- *(ls)* Upgrade exact match to case-insensitive partial search #34
- *(ui)* Add minimalist progress bar for OTP codes #26

### Miscellaneous Tasks

- Format code with cargo fmt
- *(test)* Rename integration_tests to cli.rs #24
- Update actions

### Other

- Update app version to 0.3.0, update crates

### Refactor

- Create a struct `EncryptArgs` to avoid code duplication #9
- *(config)* Simplify path display logic #12
- *(cmd)* Make `update_code` safer and more efficient
- Move Record struct to dedicated models module #17
- Move command matching into a dedicated `run()` fn
- Restructure CLI args
- Refactor `add` subcommand to return Result and better Err handling
- Introduce OtpError and centralize timestamp logic
- Update generate_otp to use Result and OtpError
- Split crypt into separate encrypt and decrypt functions
- Extract the path logic to a `resolve_codex_path` helper fn
- Clean up main and command dispatch logic #40
- *(file)* Generalize path handling and clean up I/O logic #42
- *(cmd)* Modernize command logic and presentation #44
- *(cmd)* Extract OTP calculation logic from print functions
- *(main)* Use guard clause for config command

### Testing

- *(cli)* Fix usage string match and add hermes helper
- *(cli)* Add `add_remove_isolated_flow` fn
- *(cli)* Refactor update flow
- *(cli)* Add `ls_partial_search_isolated` test to validate search
- *(cli)* Add integration test for JSON output format
## [0.1.0] - 2023-10-13
