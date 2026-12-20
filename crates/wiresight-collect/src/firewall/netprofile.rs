//! Firewall profiles by network: named profiles (Home, Work, Public by
//! default), each with its own mode, chosen by hand or automatically from
//! the network this PC is on. A rule can belong to every profile or to
//! some of them.
//!
//! A network is recognised by the hardware address of its router (the
//! gateway) and, as a fallback, by the name Wiresight gives it from the
//! adapter. Reading both is local: the adapter list and the neighbour table
//! this PC already has. Nothing is sent.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::plan::Mode;

/// Most profiles kept.
pub const MAX_PROFILES: usize = 16;
/// Most networks linked to one profile.
pub const MAX_NETWORKS: usize = 64;
/// Longest profile name.
pub const MAX_NAME: usize = 40;

/// Highest profile ID; IDs of removed profiles are used again.
pub const MAX_PROFILE_ID: u32 = 63;

/// The profiles a rule belongs to; empty means every profile. Kept small
/// (one number) because every rule carries one. Saved as a list of IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProfileSet(u64);

impl ProfileSet {
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn contains(self, id: u32) -> bool {
        (1..=MAX_PROFILE_ID).contains(&id) && self.0 & (1 << id) != 0
    }

    pub fn insert(&mut self, id: u32) {
        if (1..=MAX_PROFILE_ID).contains(&id) {
            self.0 |= 1 << id;
        }
    }

    pub fn remove(&mut self, id: u32) {
        if (1..=MAX_PROFILE_ID).contains(&id) {
            self.0 &= !(1 << id);
        }
    }

    /// The IDs, smallest first.
    pub fn ids(self) -> Vec<u32> {
        (1..=MAX_PROFILE_ID)
            .filter(|id| self.contains(*id))
            .collect()
    }
}

impl FromIterator<u32> for ProfileSet {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        let mut set = ProfileSet::default();
        for id in iter {
            set.insert(id);
        }
        set
    }
}

impl Serialize for ProfileSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.ids().serialize(s)
    }
}

impl<'de> Deserialize<'de> for ProfileSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Vec::<u32>::deserialize(d)?.into_iter().collect())
    }
}

/// A network, as far as profiles are concerned.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkId {
    /// The adapter's name and DNS suffix, such as "Wi-Fi (home.lan)".
    pub name: String,
    /// The router's hardware address, "aa:bb:cc:dd:ee:ff", or empty when
    /// not known.
    pub gateway_mac: String,
}

impl NetworkId {
    /// Whether `seen` is this network: the router's hardware address when
    /// both have one, the name otherwise.
    pub fn matches(&self, seen: &NetworkId) -> bool {
        if !self.gateway_mac.is_empty() && !seen.gateway_mac.is_empty() {
            return self.gateway_mac.eq_ignore_ascii_case(&seen.gateway_mac);
        }
        self.gateway_mac.is_empty()
            && !self.name.is_empty()
            && self.name.eq_ignore_ascii_case(&seen.name)
    }

    /// In a few words, for the interface.
    pub fn describe(&self) -> String {
        match (self.name.is_empty(), self.gateway_mac.is_empty()) {
            (false, false) => format!("{}, router {}", self.name, self.gateway_mac),
            (false, true) => self.name.clone(),
            (true, false) => format!("Router {}", self.gateway_mac),
            (true, true) => "Unknown network".to_owned(),
        }
    }
}

/// Text form of a hardware address.
pub fn mac_text(mac: [u8; 6]) -> String {
    let mut out = String::with_capacity(17);
    for (i, b) in mac.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// One profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    /// Unique and never reused within the rules file; rules refer to it.
    pub id: u32,
    pub name: String,
    pub mode: Mode,
    /// Networks that switch to this profile automatically.
    pub networks: Vec<NetworkId>,
}

impl Default for Profile {
    fn default() -> Self {
        Profile {
            id: 0,
            name: String::new(),
            mode: Mode::Normal,
            networks: Vec::new(),
        }
    }
}

/// The profiles and which one is in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profiles {
    pub list: Vec<Profile>,
    /// The profile in force.
    pub active: u32,
    /// Switch by network.
    pub automatic: bool,
    /// The profile for networks not linked to any profile.
    pub unknown: u32,
    pub next_id: u32,
}

impl Default for Profiles {
    fn default() -> Self {
        let profile = |id, name: &str, mode| Profile {
            id,
            name: name.to_owned(),
            mode,
            networks: Vec::new(),
        };
        Profiles {
            list: vec![
                profile(1, "Home", Mode::Normal),
                profile(2, "Work", Mode::Normal),
                profile(3, "Public", Mode::Ask),
            ],
            active: 1,
            automatic: false,
            unknown: 3,
            next_id: 4,
        }
    }
}

impl Profiles {
    pub fn get(&self, id: u32) -> Option<&Profile> {
        self.list.iter().find(|p| p.id == id)
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut Profile> {
        self.list.iter_mut().find(|p| p.id == id)
    }

    pub fn active(&self) -> Option<&Profile> {
        self.get(self.active)
    }

    pub fn name(&self, id: u32) -> String {
        self.get(id)
            .map_or_else(|| format!("Profile {id}"), |p| p.name.clone())
    }

    /// Fix what a hand-edited file could get wrong: no profiles, duplicate
    /// IDs, an active or "unknown network" profile that does not exist,
    /// over-long lists. The active profile's own mode is not used: the
    /// rules file's mode is the one in force.
    pub fn repaired(mut self) -> Profiles {
        self.list.truncate(MAX_PROFILES);
        let mut seen = std::collections::HashSet::new();
        self.list
            .retain(|p| (1..=MAX_PROFILE_ID).contains(&p.id) && seen.insert(p.id));
        if self.list.is_empty() {
            self = Profiles::default();
        }
        for p in &mut self.list {
            p.name = clean_name(&p.name).unwrap_or_else(|| format!("Profile {}", p.id));
            p.networks.truncate(MAX_NETWORKS);
        }
        let first = self.list[0].id;
        if self.get(self.active).is_none() {
            self.active = first;
        }
        if self.get(self.unknown).is_none() {
            self.unknown = first;
        }
        let max = self.list.iter().map(|p| p.id).max().unwrap_or(0);
        self.next_id = self.next_id.max(max + 1);
        self
    }

    /// Add a profile; returns its ID, or `None` when there are already
    /// [`MAX_PROFILES`] or the name is unusable.
    pub fn add(&mut self, name: &str, mode: Mode) -> Option<u32> {
        if self.list.len() >= MAX_PROFILES {
            return None;
        }
        let name = clean_name(name)?;
        let id = (1..=MAX_PROFILE_ID).find(|id| self.get(*id).is_none())?;
        self.next_id = self.next_id.max(id + 1);
        self.list.push(Profile {
            id,
            name,
            mode,
            networks: Vec::new(),
        });
        Some(id)
    }

    /// Remove a profile. The last one, the active one and the one for
    /// unknown networks stay.
    pub fn remove(&mut self, id: u32) -> bool {
        if self.list.len() <= 1 || id == self.active || id == self.unknown {
            return false;
        }
        let before = self.list.len();
        self.list.retain(|p| p.id != id);
        before != self.list.len()
    }

    /// Link `network` to profile `id`, taking it off any other profile.
    pub fn link(&mut self, id: u32, network: NetworkId) {
        if self.get(id).is_none() {
            return;
        }
        for p in &mut self.list {
            p.networks.retain(|n| !n.matches(&network) && *n != network);
        }
        if let Some(p) = self.get_mut(id)
            && p.networks.len() < MAX_NETWORKS
        {
            p.networks.push(network);
        }
    }

    /// Take `network` off every profile.
    pub fn unlink(&mut self, network: &NetworkId) {
        for p in &mut self.list {
            p.networks.retain(|n| !n.matches(network) && n != network);
        }
    }

    /// The profile linked to `network`, if any.
    pub fn linked(&self, network: &NetworkId) -> Option<u32> {
        self.list
            .iter()
            .find(|p| p.networks.iter().any(|n| n.matches(network)))
            .map(|p| p.id)
    }

    /// The profile for the networks this PC is on: the first network (in
    /// the order given) linked to a profile decides; otherwise the profile
    /// for unknown networks. Also returns the network that decided.
    pub fn select<'a>(&self, networks: &'a [NetworkId]) -> (u32, Option<&'a NetworkId>) {
        for network in networks {
            if let Some(id) = self.linked(network) {
                return (id, Some(network));
            }
        }
        (self.unknown, None)
    }
}

/// A profile name, trimmed and checked.
pub fn clean_name(name: &str) -> Option<String> {
    let name: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The networks this PC is on now, most useful first: adapters that are
/// up and have a router, those whose router's hardware address is known
/// first. Reads the adapter list and the neighbour table; sends nothing.
pub fn current() -> Vec<NetworkId> {
    let adapters = wiresight_win::list_adapters().unwrap_or_default();
    let neighbors = wiresight_win::neighbor_table().unwrap_or_default();
    let mut out: Vec<NetworkId> = Vec::new();
    for adapter in adapters
        .iter()
        // 24 is loopback, 131 a tunnel (VPN adapters have their own
        // gateways but are not the network the PC sits on).
        .filter(|a| a.up && a.if_type != 24 && a.if_type != 131)
    {
        let Some(gateway) = adapter
            .gateways
            .iter()
            .find(|g| g.is_ipv4())
            .or_else(|| adapter.gateways.first())
        else {
            continue;
        };
        let mac = neighbors
            .iter()
            .find(|n| n.ip == *gateway && (n.if_index == adapter.index || n.if_index == 0))
            .or_else(|| neighbors.iter().find(|n| n.ip == *gateway))
            .and_then(|n| n.mac)
            .map(mac_text)
            .unwrap_or_default();
        let name = if adapter.dns_suffix.trim().is_empty() {
            adapter.name.clone()
        } else {
            format!("{} ({})", adapter.name, adapter.dns_suffix.trim())
        };
        let id = NetworkId {
            name,
            gateway_mac: mac,
        };
        if !out.contains(&id) {
            out.push(id);
        }
    }
    out.sort_by_key(|n| n.gateway_mac.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(name: &str, mac: &str) -> NetworkId {
        NetworkId {
            name: name.into(),
            gateway_mac: mac.into(),
        }
    }

    #[test]
    fn networks_match_by_router_then_name() {
        let home = net("Wi-Fi (home.lan)", "aa:bb:cc:00:11:22");
        assert!(home.matches(&net("Ethernet", "AA:BB:CC:00:11:22")));
        assert!(!home.matches(&net("Wi-Fi (home.lan)", "aa:bb:cc:00:11:23")));
        // Without the router's address on one side, the name is not enough
        // for a profile linked by router.
        assert!(!home.matches(&net("Wi-Fi (home.lan)", "")));
        let by_name = net("Wi-Fi (office.example)", "");
        assert!(by_name.matches(&net("wi-fi (OFFICE.example)", "")));
        assert!(!by_name.matches(&net("Wi-Fi", "")));
        assert!(!net("", "").matches(&net("", "")));
        assert_eq!(
            mac_text([0xaa, 0, 1, 0x22, 0x33, 0xff]),
            "aa:00:01:22:33:ff"
        );
        assert_eq!(
            home.describe(),
            "Wi-Fi (home.lan), router aa:bb:cc:00:11:22"
        );
    }

    #[test]
    fn selects_the_linked_profile_or_the_unknown_one() {
        let mut profiles = Profiles::default();
        let home = net("Wi-Fi", "aa:aa:aa:aa:aa:aa");
        let office = net("Ethernet (corp.example)", "bb:bb:bb:bb:bb:bb");
        profiles.link(1, home.clone());
        profiles.link(2, office.clone());
        assert_eq!(profiles.select(std::slice::from_ref(&home)).0, 1);
        assert_eq!(profiles.select(&[office.clone(), home.clone()]).0, 2);
        let cafe = net("Wi-Fi", "cc:cc:cc:cc:cc:cc");
        assert_eq!(profiles.select(std::slice::from_ref(&cafe)), (3, None));
        assert_eq!(profiles.select(&[]), (3, None));
        // Linking a network elsewhere moves it.
        profiles.link(2, home.clone());
        assert_eq!(profiles.select(std::slice::from_ref(&home)).0, 2);
        assert!(profiles.get(1).is_some_and(|p| p.networks.is_empty()));
        // Unknown profiles are ignored.
        profiles.link(99, cafe.clone());
        assert_eq!(profiles.linked(&cafe), None);
    }

    #[test]
    fn add_remove_and_repair() {
        let mut profiles = Profiles::default();
        let id = profiles.add("  Travel \n", Mode::Lockdown);
        assert_eq!(id, Some(4));
        assert_eq!(profiles.name(4), "Travel");
        assert_eq!(profiles.add("   ", Mode::Normal), None);
        // The active and the unknown-network profiles stay.
        assert!(!profiles.remove(1));
        assert!(!profiles.remove(3));
        assert!(profiles.remove(4));
        assert!(!profiles.remove(4));
        for i in 0..MAX_PROFILES {
            profiles.add(&format!("P{i}"), Mode::Normal);
        }
        assert_eq!(profiles.list.len(), MAX_PROFILES);

        let damaged: Profiles = serde_json::from_str(
            r#"{"list":[{"id":5,"name":""},{"id":5,"name":"x"}],"active":9,"unknown":7}"#,
        )
        .unwrap_or_default();
        let repaired = damaged.repaired();
        assert_eq!(repaired.list.len(), 1);
        assert_eq!(repaired.active, 5);
        assert_eq!(repaired.unknown, 5);
        assert_eq!(repaired.next_id, 6);
        assert_eq!(repaired.list[0].name, "Profile 5");
        let empty: Profiles = serde_json::from_str(r#"{"list":[]}"#).unwrap_or_default();
        assert_eq!(empty.repaired().list.len(), 3);
    }
}
