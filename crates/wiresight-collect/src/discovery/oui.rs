//! Manufacturer names from hardware addresses.
//!
//! The first three bytes of a globally unique MAC address (the OUI) are
//! assigned to a manufacturer by the IEEE. A small table of common makers is
//! built in. The full IEEE registry can be downloaded on request into the
//! data folder and is then parsed locally; nothing else is ever sent.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::net::Mac;

/// Where the full registry comes from. Public, no account, about 4 MB.
pub const REGISTRY_URL: &str = "https://standards-oui.ieee.org/oui/oui.csv";

/// The download is refused above this size.
const MAX_DOWNLOAD: u64 = 16 * 1024 * 1024;

/// A downloaded file with fewer entries than this is not the registry.
const MIN_ENTRIES: usize = 1000;

const MAX_NAME: usize = 80;

/// Common manufacturers, by the first three bytes of their addresses.
/// Best effort; the full registry is a download away.
const BUILT_IN: &[(&str, &[u32])] = &[
    (
        "Apple",
        &[
            0x000393, 0x000A27, 0x000A95, 0x000D93, 0x0010FA, 0x001124, 0x001451, 0x0016CB,
            0x0017F2, 0x0019E3, 0x001B63, 0x001CB3, 0x001D4F, 0x001E52, 0x001EC2, 0x001F5B,
            0x001FF3, 0x0021E9, 0x002241, 0x002312, 0x002332, 0x00236C, 0x0023DF, 0x002436,
            0x002500, 0x00254B, 0x0025BC, 0x002608, 0x00264A, 0x0026B0, 0x0026BB, 0x3C0754,
            0x7CD1C3, 0xA45E60, 0xF01898, 0xACBC32, 0xD023DB, 0x28CFE9, 0xB8E856, 0x9801A7,
            0x705681,
        ],
    ),
    (
        "Samsung",
        &[0x0012FB, 0x0015B9, 0x001632, 0x002119, 0x002637, 0x5C0A5B],
    ),
    (
        "Google",
        &[0x001A11, 0x3C5AB4, 0xF4F5D8, 0xF4F5E8, 0x546009, 0x1CF29A],
    ),
    (
        "Amazon",
        &[
            0x44650D, 0x74C246, 0xF0272D, 0x6854FD, 0xFC65DE, 0x0C47C9, 0x84D6D0, 0x40B4CD,
        ],
    ),
    (
        "Raspberry Pi",
        &[0xB827EB, 0xDCA632, 0xE45F01, 0x28CDC1, 0xD83ADD, 0x2CCF67],
    ),
    (
        "Espressif",
        &[
            0x240AC4, 0x30AEA4, 0x84F3EB, 0xA4CF12, 0x5CCF7F, 0x600194, 0xECFABC, 0xBCDDC2,
            0xCC50E3, 0x246F28, 0x3C71BF, 0x7C9EBD, 0x8CAAB5, 0x98F4AB, 0xC44F33, 0x483FDA,
        ],
    ),
    ("VMware", &[0x005056, 0x000C29, 0x000569, 0x001C14]),
    ("VirtualBox", &[0x080027]),
    (
        "Microsoft",
        &[
            0x00155D, 0x0050F2, 0x0003FF, 0x000D3A, 0x00125A, 0x0025AE, 0x7CED8D, 0x985FD3,
        ],
    ),
    (
        "Intel",
        &[
            0x0002B3, 0x000347, 0x000423, 0x0007E9, 0x000E0C, 0x001302, 0x001320, 0x0013E8,
            0x001500, 0x00166F, 0x0016EA, 0x0018DE, 0x0019D1, 0x001B21, 0x001B77, 0x001CBF,
            0x001DE0, 0x001E64, 0x001E65, 0x001E67, 0x001F3B, 0x001F3C, 0x00215C, 0x00215D,
            0x00216A, 0x0022FA, 0x0022FB, 0x002314, 0x0024D6, 0x0024D7, 0x002710, 0x3CA9F4,
            0x8C705A, 0xA088B4, 0x7C5CF8, 0xF81654, 0x3413E8,
        ],
    ),
    ("Realtek", &[0x00E04C]),
    (
        "Dell",
        &[
            0x001422, 0x00065B, 0x000874, 0x000BDB, 0x000D56, 0x000F1F, 0x001143, 0x00123F,
            0x001372, 0x0015C5, 0x00188B, 0x0019B9, 0x001AA0, 0x001C23, 0x001D09, 0x001E4F,
            0x002170, 0x00219B, 0x002219, 0x0023AE, 0x0024E8, 0x002564, 0x0026B9, 0x180373,
            0xF8B156, 0xB8CA3A, 0xD4BED9, 0x14FEB5,
        ],
    ),
    (
        "HP",
        &[
            0x0001E6, 0x0001E7, 0x0002A5, 0x0004EA, 0x000802, 0x000883, 0x000A57, 0x000BCD,
            0x000D9D, 0x000E7F, 0x000F20, 0x000F61, 0x001083, 0x00110A, 0x001185, 0x001279,
            0x001321, 0x001438, 0x0014C2, 0x001560, 0x001635, 0x001708, 0x0017A4, 0x0018FE,
            0x0019BB, 0x001A4B, 0x001B78, 0x001CC4, 0x001E0B, 0x001F29, 0x00215A, 0x002264,
            0x00237D, 0x002481, 0x0025B3, 0x002655, 0x3CD92B, 0x9C8E99, 0xA0D3C1, 0x10604B,
            0x2C4138, 0x645106, 0x80C16E, 0x98E7F4,
        ],
    ),
    ("Brother", &[0x008077, 0x001BA9, 0x30055C, 0x3C2AF4]),
    ("Canon", &[0x000085, 0x001E8F]),
    ("Epson", &[0x000048, 0x0026AB, 0x64EB8C]),
    ("Xerox", &[0x0000AA]),
    ("Lexmark", &[0x000400, 0x002000]),
    ("Ricoh", &[0x000074, 0x002673]),
    ("Kyocera", &[0x00C0EE]),
    ("Synology", &[0x001132, 0x9009D0]),
    ("QNAP", &[0x00089B, 0x245EBE]),
    ("Western Digital", &[0x0090A9, 0x0014EE]),
    (
        "Sonos",
        &[
            0x000E58, 0x5CAAFD, 0x949F3E, 0x7828CA, 0xB8E937, 0x48A6B8, 0x347E5C,
        ],
    ),
    (
        "Roku",
        &[
            0xB0A737, 0xDC3A5E, 0xCC6DA0, 0x080581, 0xAC3A7A, 0xB83E59, 0xD83134, 0x84EAED,
        ],
    ),
    ("Philips Hue", &[0x001788, 0xECB5FA]),
    ("Nest", &[0x18B430, 0x641666]),
    ("ecobee", &[0x446132]),
    ("Wyze", &[0x2CAA8E, 0x7C78B2, 0xD03F27]),
    ("Bose", &[0x0452C7, 0x08DF1F, 0x2C41A1, 0x4C875D, 0x60ABD2]),
    ("Denon / Marantz", &[0x0005CD]),
    ("Yamaha", &[0x00A0DE]),
    ("iRobot", &[0x501479]),
    ("NVIDIA", &[0x00044B, 0x48B02D]),
    (
        "TP-Link",
        &[
            0x50C7BF, 0x14CC20, 0xF4F26D, 0x98DAC4, 0xC006C3, 0x60E327, 0xEC086B, 0xA42BB0,
            0x10FEED, 0x18A6F7, 0xB04E26, 0x1C3BF3, 0x30B5C2, 0x54C80F, 0x647002, 0x90F652,
            0xAC84C6, 0xC46E1F, 0xE8DE27, 0xF81A67,
        ],
    ),
    (
        "Netgear",
        &[
            0x00095B, 0x000FB5, 0x00146C, 0x00184D, 0x001B2F, 0x001E2A, 0x001F33, 0x00223F,
            0x0024B2, 0x0026F2, 0x204E7F, 0xA040A0, 0x9C3DCF, 0xC03F0E, 0x28C68E, 0x2CB05D,
            0x4494FC, 0x841B5E, 0xA021B7, 0xB07FB9, 0xE0469A, 0xE091F5,
        ],
    ),
    (
        "Ubiquiti",
        &[
            0x00156D, 0x002722, 0x24A43C, 0x44D9E7, 0x687251, 0x802AA8, 0xF09FC2, 0x788A20,
            0xFCECDA, 0x0418D6, 0x18E829, 0x7483C2, 0xB4FBE4, 0xDC9FDB, 0xE063DA,
        ],
    ),
    ("Cisco", &[0x00000C]),
    (
        "Linksys",
        &[
            0x000625, 0x000C41, 0x000F66, 0x001217, 0x001310, 0x0014BF, 0x0016B6, 0x001839,
            0x0018F8, 0x001A70, 0x001C10, 0x001D7E, 0x001EE5, 0x002129, 0x00226B, 0x002369,
            0x00259C,
        ],
    ),
    (
        "D-Link",
        &[
            0x00055D, 0x000D88, 0x000F3D, 0x001195, 0x001346, 0x0015E9, 0x00179A, 0x00195B,
            0x001B11, 0x001CF0, 0x001E58, 0x002191, 0x0022B0, 0x002401, 0x00265A, 0x1C7EE5,
            0x28107B, 0x1CAFF7, 0x14D64D, 0x84C9B2, 0xC8BE19, 0xF07D68, 0xB8A386,
        ],
    ),
    (
        "ASUS",
        &[
            0x000C6E, 0x000EA6, 0x00112F, 0x0011D8, 0x0013D4, 0x0015F2, 0x001731, 0x0018F3,
            0x001A92, 0x001BFC, 0x001D60, 0x001E8C, 0x001FC6, 0x002215, 0x002354, 0x00248C,
            0x002618, 0x04D4C4, 0x2C56DC, 0x1C872C, 0x50465D, 0xAC220B, 0x08606E, 0x10BF48,
            0x14DAE9, 0x3085A9, 0x382C4A, 0x40167E, 0x5404A6, 0x6045CB, 0x74D02B, 0x88D7F6,
            0x9C5C8E, 0xBCEE7B, 0xD850E6, 0xE03F49, 0xF07959, 0xF46D04,
        ],
    ),
    (
        "AVM (FRITZ!Box)",
        &[
            0x00040E, 0x246511, 0x3CA62F, 0x5C4979, 0x7CFF4D, 0xBC0543, 0xC02506, 0xC80E14,
            0xDC396F, 0xE0286D, 0x2C91AB, 0x3810D5, 0x0896D7, 0x3431C4, 0x989BCB, 0xCCCE1E,
            0xE8DF70, 0x444E6D, 0x9CC7A6,
        ],
    ),
    (
        "MikroTik",
        &[
            0x000C42, 0x18FD74, 0x2CC81B, 0x488F5A, 0x4C5E0C, 0x64D154, 0x6C3B6B, 0x744D28,
            0xB869F4, 0xCC2DE0, 0xD4CA6D, 0xDC2C6E, 0xE48D8C,
        ],
    ),
    ("Zyxel", &[0x001349, 0x0019CB, 0x0023F8, 0x00A0C5]),
    ("Aruba", &[0x000B86, 0x001A1E, 0x24DEC6]),
    ("Fortinet", &[0x00090F]),
    ("Supermicro", &[0x002590, 0x0CC47A, 0xAC1F6B]),
    (
        "Gigabyte",
        &[
            0x001FD0, 0x00241D, 0x1C6F65, 0x50E549, 0x74D435, 0x94DE80, 0xE0D55E, 0xFCAA14,
            0xB42E99, 0x18C04D,
        ],
    ),
    ("Atheros", &[0x00037F]),
    ("Broadcom", &[0x001018]),
    (
        "Nintendo",
        &[
            0x0009BF, 0x001656, 0x0017AB, 0x00191D, 0x0019FD, 0x001AE9, 0x001B7A, 0x001BEA,
            0x001CBE, 0x001DBC, 0x001E35, 0x001EA9, 0x001F32, 0x001FC5, 0x002147, 0x0021BD,
            0x00224C, 0x0022AA, 0x0022D7, 0x002331, 0x0023CC, 0x00241E, 0x002444, 0x0024F3,
            0x0025A0, 0x002659, 0x002709, 0x34AF2C, 0x40D28A, 0x58BDA3, 0x78A2A0, 0x7CBB8A,
            0x8C56C5, 0x98B6E9, 0x9CE635, 0xA45C27, 0xB8AE6E, 0xCC9E00, 0xD86BF7, 0xE00C7F,
            0xE84ECE, 0x0403D6, 0x5C521E, 0x2C10C1, 0x182A7B,
        ],
    ),
    (
        "Sony Interactive (PlayStation)",
        &[
            0x00041F, 0x001315, 0x0015C1, 0x0019C5, 0x001D0D, 0x001FA7, 0x00248D, 0x280DFC,
            0x709E29, 0xA8E3EE, 0xF8461C, 0xF8D0AC, 0xFC0FE6, 0x00D9D1, 0x2CCC44, 0x78C881,
            0xBC60A7, 0xC863F1, 0x0CFE45,
        ],
    ),
    (
        "Sony",
        &[
            0x00014A, 0x0013A9, 0x001A80, 0x001DBA, 0x0024BE, 0x30F9ED, 0x544249,
        ],
    ),
    (
        "LG Electronics",
        &[
            0x001C62, 0x001E75, 0x001F6B, 0x001FE3, 0x0021FB, 0x0022A9, 0x002483, 0x0025E5,
            0x0026E2, 0x00AA70, 0x10683F, 0x388C50, 0x64995D, 0x88C9D0, 0xA823FE, 0xC4366C,
            0xCC2D8C,
        ],
    ),
    (
        "Xiaomi",
        &[
            0x286C07, 0x34CE00, 0x508F4C, 0x640980, 0x64B473, 0x742344, 0x7811DC, 0x7C1DD9,
            0x8CBEBE, 0x98FAE3, 0x9C99A0, 0xA086C6, 0xACF7F3, 0xC40BCB, 0xD4970B, 0xF0B429,
            0xF8A45F, 0xFC64BA,
        ],
    ),
    (
        "Huawei",
        &[
            0x001882, 0x001E10, 0x002568, 0x00259E, 0x00464B, 0x00E0FC, 0x04C06F, 0x0819A6,
            0x20F3A3, 0x283152, 0x4846FB, 0x548998, 0x70723C, 0x80FB06, 0x8853D4, 0xACE215,
            0xE0247F, 0xF4C714,
        ],
    ),
    ("OnePlus", &[0x94652D, 0xC0EEFB]),
    (
        "Hikvision",
        &[
            0x4419B6, 0xC056E3, 0x2857BE, 0xBCAD28, 0x4CBD8F, 0x54C415, 0x8CE748, 0xA41437,
            0xC42F90, 0xE0CA3C,
        ],
    ),
    (
        "Dahua",
        &[0x3CEF8C, 0x9002A9, 0x14A78B, 0x4C11BF, 0xA0BD1D, 0xE0508B],
    ),
    (
        "Belkin",
        &[
            0x001150, 0x00173F, 0x001CDF, 0x002275, 0x08863B, 0x94103E, 0xB4750E, 0xEC1A59,
        ],
    ),
    ("Withings", &[0x0024E4]),
];

/// Which list vendor names come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OuiSource {
    BuiltIn {
        entries: usize,
    },
    /// The IEEE registry, downloaded at `at` (Unix seconds, the file's
    /// modification time).
    Registry {
        entries: usize,
        at: u64,
    },
}

/// Manufacturer lookup.
#[derive(Debug, Clone)]
pub struct OuiDb {
    registry: HashMap<[u8; 3], Box<str>>,
    source: OuiSource,
}

fn built_in_lookup(oui: [u8; 3]) -> Option<&'static str> {
    let key = u32::from_be_bytes([0, oui[0], oui[1], oui[2]]);
    BUILT_IN
        .iter()
        .find(|(_, prefixes)| prefixes.contains(&key))
        .map(|(name, _)| *name)
}

fn built_in_count() -> usize {
    BUILT_IN.iter().map(|(_, p)| p.len()).sum()
}

impl Default for OuiDb {
    fn default() -> Self {
        OuiDb {
            registry: HashMap::new(),
            source: OuiSource::BuiltIn {
                entries: built_in_count(),
            },
        }
    }
}

impl OuiDb {
    /// The downloaded registry from `file` if there is a usable one, or the
    /// built-in table.
    pub fn load(file: Option<&Path>) -> Self {
        let Some(file) = file else {
            return OuiDb::default();
        };
        let Ok(text) = std::fs::read_to_string(file) else {
            return OuiDb::default();
        };
        match parse_csv(&text) {
            Ok(registry) if registry.len() >= MIN_ENTRIES => {
                let at = std::fs::metadata(file)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs());
                OuiDb {
                    source: OuiSource::Registry {
                        entries: registry.len(),
                        at,
                    },
                    registry,
                }
            }
            _ => OuiDb::default(),
        }
    }

    pub fn source(&self) -> &OuiSource {
        &self.source
    }

    /// The manufacturer of a globally unique address. `None` for
    /// randomised (locally administered) addresses, which name no maker.
    pub fn lookup(&self, mac: Mac) -> Option<String> {
        if mac.is_locally_administered() || !mac.is_unicast() {
            return None;
        }
        let oui = mac.oui();
        if let Some(name) = self.registry.get(&oui) {
            return Some(short_name(name));
        }
        built_in_lookup(oui).map(str::to_owned)
    }
}

/// Split one CSV line into fields, honouring quotes and doubled quotes.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', true) => quoted = false,
            ('"', false) if field.is_empty() => quoted = true,
            (',', false) => fields.push(std::mem::take(&mut field)),
            (c, _) => field.push(c),
        }
    }
    fields.push(field);
    fields
}

/// Parse the IEEE `oui.csv` registry: `Registry,Assignment,Organization
/// Name,Organization Address`. Rows that do not fit are skipped.
pub fn parse_csv(text: &str) -> Result<HashMap<[u8; 3], Box<str>>, String> {
    let mut lines = text.lines();
    let header = lines.next().ok_or("The file is empty.")?;
    let header = header.trim_start_matches('\u{feff}');
    if !header
        .to_ascii_lowercase()
        .starts_with("registry,assignment")
    {
        return Err("This is not the IEEE registry file.".into());
    }
    let mut out = HashMap::new();
    for line in lines {
        // Quoted addresses can span lines; only the first three fields
        // matter and they never do, so continuation lines simply fail the
        // checks below.
        let fields = csv_fields(line);
        let [registry, assignment, name, ..] = fields.as_slice() else {
            continue;
        };
        if registry.trim() != "MA-L" {
            continue;
        }
        let hex = assignment.trim();
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(value) = u32::from_str_radix(hex, 16) else {
            continue;
        };
        let [_, a, b, c] = value.to_be_bytes();
        let name: String = name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME)
            .collect();
        if !name.is_empty() {
            out.insert([a, b, c], name.into_boxed_str());
        }
    }
    Ok(out)
}

/// A manufacturer name without the legal suffix: "Apple, Inc." becomes
/// "Apple".
pub fn short_name(name: &str) -> String {
    const SUFFIXES: &[&str] = &[
        ", inc.",
        ", inc",
        " inc.",
        " inc",
        " co., ltd.",
        " co.,ltd.",
        " co., ltd",
        " co.,ltd",
        " co. ltd.",
        " co ltd",
        ", ltd.",
        " ltd.",
        " ltd",
        " limited",
        " corporation",
        " corp.",
        " corp",
        " gmbh",
        " llc",
        " ag",
        " s.a.",
        " b.v.",
        " a/s",
        " ab",
        " oy",
        " s.p.a.",
        " pte",
        " pty",
    ];
    let mut out = name.trim().to_owned();
    loop {
        let lower = out.to_lowercase();
        let Some(suffix) = SUFFIXES.iter().find(|s| lower.ends_with(*s)) else {
            break;
        };
        let keep = out.len() - suffix.len();
        if keep == 0 || !out.is_char_boundary(keep) {
            break;
        }
        out.truncate(keep);
        out = out.trim_end_matches([',', ' ', '.']).to_owned();
    }
    if out.is_empty() { name.to_owned() } else { out }
}

/// Where the downloaded registry is kept.
pub fn registry_file(data_dir: &Path) -> PathBuf {
    data_dir.join("network").join("oui.csv")
}

/// Download the IEEE registry over HTTPS, check that it parses, and save
/// it. Returns the number of manufacturers. Only runs when the user asks.
pub fn download(file: &Path) -> Result<usize, String> {
    use ureq::Agent;
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

    let agent: Agent = Agent::config_builder()
        .https_only(true)
        .max_redirects(2)
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent("Wiresight")
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    let mut response = agent
        .get(REGISTRY_URL)
        .call()
        .map_err(|e| format!("Could not download the registry: {e}"))?;
    let text = response
        .body_mut()
        .with_config()
        .limit(MAX_DOWNLOAD)
        .read_to_string()
        .map_err(|e| format!("Could not read the registry: {e}"))?;
    let parsed = parse_csv(&text)?;
    if parsed.len() < MIN_ENTRIES {
        return Err("The downloaded file does not look like the registry.".into());
    }
    crate::config::write_atomic(file, text.as_bytes())
        .map_err(|e| format!("Could not save the registry: {e}"))?;
    Ok(parsed.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\u{feff}Registry,Assignment,Organization Name,Organization Address\r\n\
MA-L,3C0754,\"Apple, Inc.\",1 Infinite Loop Cupertino CA US 95014 \r\n\
MA-L,00E04C,REALTEK SEMICONDUCTOR CORP.,\"No. 2, Innovation Road II Hsinchu TW 300 \"\r\n\
MA-L,ABCDEF,\"Quote \"\"Test\"\" Co., Ltd.\",Somewhere\r\n\
MA-M,123456,Not a MA-L row,Nowhere\r\n\
MA-L,XYZ123,Bad hex,Nowhere\r\n\
MA-L,12,Too short,Nowhere\r\n\
garbage line without commas\r\n";

    #[test]
    fn parses_registry_csv() {
        let map = parse_csv(FIXTURE).expect("parse");
        assert_eq!(map.len(), 3);
        assert_eq!(&*map[&[0x3C, 0x07, 0x54]], "Apple, Inc.");
        assert_eq!(&*map[&[0x00, 0xE0, 0x4C]], "REALTEK SEMICONDUCTOR CORP.");
        assert_eq!(&*map[&[0xAB, 0xCD, 0xEF]], "Quote \"Test\" Co., Ltd.");
        assert!(parse_csv("hello,world\n").is_err());
        assert!(parse_csv("").is_err());
    }

    #[test]
    fn shortens_names() {
        assert_eq!(short_name("Apple, Inc."), "Apple");
        assert_eq!(
            short_name("REALTEK SEMICONDUCTOR CORP."),
            "REALTEK SEMICONDUCTOR"
        );
        assert_eq!(
            short_name("Hon Hai Precision Ind. Co.,Ltd."),
            "Hon Hai Precision Ind"
        );
        assert_eq!(short_name("Sonos, Inc."), "Sonos");
        assert_eq!(short_name("AVM GmbH"), "AVM");
        assert_eq!(short_name("Inc"), "Inc");
    }

    #[test]
    fn looks_up_vendors() {
        let db = OuiDb::default();
        let apple: Mac = "3c:07:54:12:34:56".parse().expect("mac");
        assert_eq!(db.lookup(apple).as_deref(), Some("Apple"));
        let pi: Mac = "b8:27:eb:00:00:01".parse().expect("mac");
        assert_eq!(db.lookup(pi).as_deref(), Some("Raspberry Pi"));
        let random: Mac = "da:a1:19:00:00:01".parse().expect("mac");
        assert_eq!(db.lookup(random), None);
        assert!(matches!(db.source(), OuiSource::BuiltIn { entries } if *entries > 300));

        // A registry file overrides the built-in table.
        let dir = std::env::temp_dir().join(format!("wiresight-oui-{}", std::process::id()));
        let file = dir.join("oui.csv");
        let mut text = String::from(FIXTURE);
        for i in 0..MIN_ENTRIES {
            text.push_str(&format!(
                "MA-L,{:06X},Maker {i} Ltd.,Street\r\n",
                0x100000 + i
            ));
        }
        crate::config::write_atomic(&file, text.as_bytes()).expect("write");
        let loaded = OuiDb::load(Some(&file));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(loaded.source(), OuiSource::Registry { entries, .. } if *entries == MIN_ENTRIES + 3)
        );
        let maker: Mac = "10:00:05:00:00:00".parse().expect("mac");
        assert_eq!(loaded.lookup(maker).as_deref(), Some("Maker 5"));
        assert_eq!(loaded.lookup(apple).as_deref(), Some("Apple"));
        // Missing file: built-in.
        assert!(matches!(
            OuiDb::load(Some(Path::new("Z:/does/not/exist.csv"))).source(),
            OuiSource::BuiltIn { .. }
        ));
    }

    #[test]
    fn built_in_table_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for (name, prefixes) in BUILT_IN {
            for p in *prefixes {
                assert!(*p <= 0xFF_FFFF, "{name} {p:06X}");
                // A built-in maker's prefix must be globally unique.
                assert_eq!((p >> 16) & 0x02, 0, "{name} {p:06X}");
                assert!(seen.insert(*p), "duplicate {p:06X} ({name})");
            }
        }
    }
}
