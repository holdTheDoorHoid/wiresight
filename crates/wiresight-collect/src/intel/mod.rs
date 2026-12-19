//! Facts about remote addresses: location, network owner (ISP, organisation,
//! ASN) and registration details.

use serde::{Deserialize, Serialize};

/// Remote address information settings. Saved with the app's preferences.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {}
