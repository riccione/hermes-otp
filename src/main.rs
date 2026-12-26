#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;

mod args;
mod cmd;
mod crypto;
mod error;
mod file;
mod input;
mod models;
mod otp;
mod otpauth;
mod output;
mod render;
mod ui;
mod validation;
mod vault;

use args::{Cli, Commands};
use clap::{CommandFactory, Parser};
use error::{EXIT_PARTIAL, EXIT_SUCCESS};

fn main() {
    let cli = Cli::parse();

    let codex_path = match resolve_codex_path(&cli) {
        Ok(path) => path,
        Err(e) => fail(e),
    };

    if let Err(e) = run(cli.command, codex_path) {
        fail(e);
    }
}

fn fail(error: error::AppError) -> ! {
    if error.exit_code != EXIT_SUCCESS {
        let label = if error.exit_code == EXIT_PARTIAL {
            "Warning"
        } else {
            "Error"
        };
        output::status_line(format_args!("{label}: {error}"));
    }
    std::process::exit(error.exit_code);
}

fn resolve_codex_path(cli: &Cli) -> Result<PathBuf, error::AppError> {
    // priority 1 => --path
    // priority 2 => env var HERMES_OTP_PATH
    // priority 3 => default location ~/.config/hermes-otp/
    if let Some(path) = &cli.path {
        return Ok(path.clone());
    }
    if let Ok(path) = std::env::var("HERMES_OTP_PATH") {
        return Ok(PathBuf::from(path));
    }
    file::get_default_path().map_err(error::AppError::from)
}

fn run(command: Commands, codex_path: PathBuf) -> Result<(), error::AppError> {
    match command {
        Commands::Add {
            alias,
            code,
            code_stdin,
            algorithm,
            digits,
            period,
            hotp,
            counter,
            otpauth: otpauth_uri,
            import: import_file,
            password,
        } => {
            // Defaults are applied below so we can tell when the user set them.
            let custom_params = algorithm.is_some()
                || digits.is_some()
                || period.is_some()
                || hotp
                || counter.is_some();

            if let Some(uri) = otpauth_uri {
                let uri = zeroize::Zeroizing::new(uri);
                cmd::add_from_otpauth(&codex_path, uri.as_str(), &password)?;
            } else if let Some(file_path) = import_file {
                cmd::add_batch(&codex_path, &file_path, &password)?;
            } else {
                let code = if code_stdin {
                    Some(input::read_secret_stdin()?)
                } else {
                    code.map(zeroize::Zeroizing::new)
                };

                if let Some(uri) = code.as_deref().filter(|c| c.starts_with("otpauth://")) {
                    // A URI passed via -c already carries its own parameters.
                    if custom_params {
                        return Err("cannot combine record flags \
                                    (--algorithm/--digits/--period/--hotp/--counter) \
                                    with an otpauth:// URI. Nothing was changed."
                            .into());
                    }

                    if alias.is_some() {
                        return Err("an otpauth:// URI already contains the alias; \
                                    do not pass ALIAS as well. Nothing was changed."
                            .into());
                    }

                    cmd::add_from_otpauth(&codex_path, uri, &password)?;
                } else {
                    let alias = alias.ok_or("alias is required")?;
                    let code = code.ok_or("code is required")?;

                    let otp_type = if hotp {
                        crate::models::OtpType::Hotp
                    } else {
                        crate::models::OtpType::Totp
                    };

                    cmd::add(
                        &codex_path,
                        &alias,
                        code.as_str(),
                        algorithm.unwrap_or_default().as_str(),
                        digits.unwrap_or(6),
                        period.unwrap_or(30),
                        otp_type,
                        counter.unwrap_or(0),
                        &password,
                    )?;
                }
            }
        }

        Commands::Remove { alias } => {
            cmd::remove(&codex_path, &alias)?;
        }

        Commands::Update {
            alias,
            code,
            code_stdin,
            counter,
            password,
        } => {
            let code = if code_stdin {
                Some(input::read_secret_stdin()?)
            } else {
                code.map(zeroize::Zeroizing::new)
            };
            cmd::update_code(
                &codex_path,
                &alias,
                code.as_ref().map(|code| code.as_str()),
                counter,
                &password,
            )?;
        }

        Commands::Passwd {
            password,
            new_password,
            new_password_file,
        } => {
            cmd::passwd(&codex_path, &password, &new_password, &new_password_file)?;
        }

        Commands::Rename {
            old_alias,
            new_alias,
            password,
        } => {
            cmd::rename(&codex_path, &old_alias, &new_alias, &password)?;
        }

        Commands::Ls {
            alias,
            quiet,
            format,
            password,
            exact,
            fuzzy,
        } => {
            cmd::ls(&codex_path, &alias, &password, &format, quiet, exact, fuzzy)?;
        }

        Commands::Hotp {
            alias,
            quiet,
            format,
            password,
        } => {
            cmd::hotp(&codex_path, &alias, &password, &format, quiet)?;
        }

        Commands::Encrypt { password } => {
            cmd::encrypt(&codex_path, &password)?;
        }

        Commands::Config => {
            if !codex_path.exists() {
                return Err(
                    format!("Codex file does not exist at {}", codex_path.display()).into(),
                );
            }

            output::stdout_line(format_args!("{}", codex_path.display()))?;
        }

        Commands::Completions { shell } => {
            let mut command = Cli::command();
            let bin_name = command.get_name().to_string();
            let mut script = Vec::new();
            clap_complete::aot::generate(shell, &mut command, bin_name, &mut script);

            output::stdout_bytes(&script)?;
        }

        Commands::Export { output } => {
            cmd::export(&codex_path, &output)?;
        }

        Commands::Import {
            input,
            password,
            destination_password,
        } => {
            cmd::import(&codex_path, &input, &password, &destination_password)?;
        }
    }
    Ok(())
}
