//! A single stdio connection to the bundled macOS Lab core. There is deliberately
//! no general-purpose RPC, configuration path or background-attach API.
mod protocol;
mod session;

pub use protocol::{Phase, Snapshot};
pub use session::Session;
