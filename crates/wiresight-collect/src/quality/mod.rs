//! Internet connection quality: scheduled latency, loss, DNS and speed
//! tests, their history, and what they say about the connection.

use serde::{Deserialize, Serialize};

/// Connection quality settings. Saved with the app's preferences.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {}
