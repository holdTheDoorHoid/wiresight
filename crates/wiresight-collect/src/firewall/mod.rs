//! Firewall: rules that block or allow programs and connections, applied
//! through the Windows Filtering Platform.

use serde::{Deserialize, Serialize};

/// Firewall settings. Saved with the app's preferences.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {}
