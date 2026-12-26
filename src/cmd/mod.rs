//! Command orchestration: validates input, locks and reads the codex, and
//! delegates output to the render and UI layers.

mod add;
mod hotp;
mod ls;
mod records;
mod transfer;
mod vault;

pub use add::{add, add_batch, add_from_otpauth};
pub use hotp::hotp;
pub use ls::ls;
pub use records::{remove, rename, update_code};
pub use transfer::{export, import};
pub use vault::{encrypt, passwd};
