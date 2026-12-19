//! Network discovery: devices on the local network, and an audit of open
//! ports on this PC and on those devices.

use serde::{Deserialize, Serialize};

/// Discovery and port audit settings. Saved with the app's preferences.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {}
