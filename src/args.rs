use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(author, version, about, long_about = None)] // Read from Cargo.toml
pub struct Cli {
    #[arg(short, long, global = true, help = "Custom path to the codex file")]
    pub path: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(ValueEnum, Clone, Debug, Default)]
pub enum OutputFormat {
    #[default]
    Table,
    Json,
}

#[derive(ValueEnum, Clone, Copy, Debug, Default)]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "sha1",
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha512 => "sha512",
        }
    }
}

#[derive(clap::Args, Debug, Default)]
pub struct PasswordArgs {
    /// WARNING: Using this flag leaves password in shell history.
    #[clap(long, verbatim_doc_comment, conflicts_with_all = ["password_file", "password_stdin"])]
    pub password: Option<String>,
    /// Read the password from FILE (one trailing line ending is removed)
    #[clap(long, value_name = "FILE", conflicts_with_all = ["password", "password_stdin"])]
    pub password_file: Option<PathBuf>,
    /// Read the password from standard input (one trailing line ending is removed)
    #[clap(long, conflicts_with_all = ["password", "password_file"])]
    pub password_stdin: bool,
}

#[derive(clap::Args, Debug, Default)]
pub struct DestinationPasswordArgs {
    /// WARNING: Using this flag leaves password in shell history.
    #[clap(
        long,
        verbatim_doc_comment,
        conflicts_with_all = ["destination_password_file", "destination_password_stdin"]
    )]
    pub destination_password: Option<String>,
    /// Read the destination vault password from FILE (one trailing line ending is removed)
    #[clap(
        long,
        value_name = "FILE",
        conflicts_with_all = ["destination_password", "destination_password_stdin"]
    )]
    pub destination_password_file: Option<PathBuf>,
    /// Read the destination vault password from standard input (one trailing line ending is removed)
    #[clap(
        long,
        conflicts_with_all = [
            "destination_password",
            "destination_password_file",
            "password_stdin"
        ]
    )]
    pub destination_password_stdin: bool,
}

const QUIET_LONG_HELP: &str = "Plain output, intended for scripts and pipelines: no countdown bar and no \"Press any key to exit\" prompt.

With a single ALIAS match, prints only the code on one line:
  $ hermes-otp ls -q git
  508183

When multiple records match (or no ALIAS is given), prints the plain
table without the countdown bar.

Does not change the output format: combine with -f json for JSON.";

#[derive(Subcommand)]
pub enum Commands {
    /// Adds code to hermes-otp
    Add {
        /// Alias for the entry (required unless using --otpauth or --import)
        alias: Option<String>,
        /// Secret code or otpauth:// URI (required unless using --otpauth or --import)
        #[clap(short = 'c', long)]
        code: Option<String>,
        /// Read the secret code or otpauth:// URI from standard input
        #[clap(long, conflicts_with_all = ["code", "otpauth", "import", "password_stdin"])]
        code_stdin: bool,
        /// Hash algorithm [default: sha1]
        #[arg(short = 'a', long, value_enum, conflicts_with_all = ["otpauth", "import"])]
        algorithm: Option<Algorithm>,
        /// Number of digits in the generated code [default: 6]
        #[arg(short = 'd', long, conflicts_with_all = ["otpauth", "import"])]
        digits: Option<u32>,
        /// Time step in seconds [default: 30]
        #[arg(short = 't', long, conflicts_with_all = ["otpauth", "import", "hotp"])]
        period: Option<u32>,
        /// Create an HOTP (counter-based) record instead of a TOTP record
        #[clap(long, conflicts_with_all = ["otpauth", "import"])]
        hotp: bool,
        /// Initial HOTP counter [default: 0]; requires --hotp
        #[clap(long, requires = "hotp", conflicts_with_all = ["otpauth", "import"])]
        counter: Option<u64>,
        /// Import from otpauth:// URI
        #[clap(long, conflicts_with_all = ["code", "alias"])]
        otpauth: Option<String>,
        /// Import multiple otpauth:// URIs from a file (one per line)
        #[clap(long, conflicts_with_all = ["code", "otpauth"])]
        import: Option<String>,
        #[clap(flatten)]
        password: PasswordArgs,
    },
    /// Remove code from hermes-otp
    Remove { alias: String },
    /// Update a record's secret and/or HOTP counter by alias
    Update {
        alias: String,
        /// New secret code. Omit when only resetting --counter.
        #[clap(short = 'c', long, required_unless_present_any = ["counter", "code_stdin"])]
        code: Option<String>,
        /// Read the new secret code from standard input
        #[clap(long, conflicts_with_all = ["code", "password_stdin"])]
        code_stdin: bool,
        /// Reset the HOTP counter to this value before the next code
        #[clap(long)]
        counter: Option<u64>,
        #[clap(flatten)]
        password: PasswordArgs,
    },
    /// Change the master password of the vault
    Passwd {
        #[clap(flatten)]
        password: PasswordArgs,
        /// WARNING: Using this flag leaves the new password in shell history.
        #[clap(long, verbatim_doc_comment, conflicts_with = "new_password_file")]
        new_password: Option<String>,
        /// Read the new password from FILE (one trailing line ending is removed)
        #[clap(long, value_name = "FILE", conflicts_with = "new_password")]
        new_password_file: Option<PathBuf>,
    },
    /// Rename alias
    Rename {
        old_alias: String,
        new_alias: String,
        #[clap(flatten)]
        password: PasswordArgs,
    },
    /// Get codes for all/alias records
    Ls {
        alias: Option<String>,
        #[arg(
            short,
            long,
            help = "Plain output for scripts: no countdown bar or interactive prompt",
            long_help = QUIET_LONG_HELP
        )]
        quiet: bool,
        /// Match the alias exactly (case-sensitive). Conflicts with --fuzzy.
        /// The default lookup is case-insensitive.
        #[clap(short, long, conflicts_with = "fuzzy", verbatim_doc_comment)]
        exact: bool,
        /// Fuzzy search across aliases (sorted by match score)
        #[clap(short = 'z', long, conflicts_with = "exact")]
        fuzzy: bool,
        #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[clap(flatten)]
        password: PasswordArgs,
    },
    /// Generate the next HOTP code and advance its counter
    Hotp {
        /// Alias of the HOTP record (exact, case-sensitive)
        alias: String,
        /// Print only the code
        #[arg(short, long)]
        quiet: bool,
        #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[clap(flatten)]
        password: PasswordArgs,
    },
    /// Encrypt all legacy plaintext records under the vault key
    Encrypt {
        #[clap(flatten)]
        password: PasswordArgs,
    },
    /// Show location of codex file
    Config,
    /// Print a shell completion script to stdout
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::aot::Shell,
    },
    /// Export codex to a JSON file
    Export {
        /// Output file path
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
    /// Import records from a JSON file
    Import {
        /// Input JSON file path
        input: PathBuf,
        #[clap(flatten)]
        password: PasswordArgs,
        #[clap(flatten)]
        destination_password: DestinationPasswordArgs,
    },
}
