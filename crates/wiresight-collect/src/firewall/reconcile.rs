//! What to change in Windows so its filters match the plan. Pure.
//!
//! Filter keys are hashes of the filter's whole content (see `plan.rs`),
//! so comparing keys is enough: a changed rule has a new key, its old
//! filter is removed and the new one added.

use std::collections::HashSet;

use wiresight_win::wfp::{FilterSpec, InstalledFilter};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Filters of Wiresight's provider that should not be there.
    pub remove: Vec<InstalledFilter>,
    /// Filters that should be there and are not.
    pub add: Vec<FilterSpec>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.add.is_empty()
    }
}

/// Changes that turn `installed` (Wiresight's filters now in Windows) into
/// `desired`. Each desired filter is added once even if listed twice.
pub fn diff(desired: &[FilterSpec], installed: &[InstalledFilter]) -> Diff {
    let wanted: HashSet<u128> = desired.iter().map(|f| f.key).collect();
    let mut present = HashSet::new();
    let mut remove = Vec::new();
    for filter in installed {
        // Windows keeps keys unique, but a stray duplicate goes too.
        if wanted.contains(&filter.key) && present.insert(filter.key) {
            continue;
        }
        remove.push(filter.clone());
    }
    let mut added = HashSet::new();
    let add = desired
        .iter()
        .filter(|f| !present.contains(&f.key) && added.insert(f.key))
        .cloned()
        .collect();
    Diff { remove, add }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiresight_win::wfp::{FilterAction, Layer, Persistence};

    fn spec(key: u128) -> FilterSpec {
        FilterSpec {
            key,
            name: format!("f{key}"),
            description: String::new(),
            layer: Layer::ConnectV4,
            action: FilterAction::Block,
            weight: 1,
            persistence: Persistence::Persistent,
            conditions: Vec::new(),
        }
    }

    fn installed(key: u128, id: u64) -> InstalledFilter {
        InstalledFilter {
            key,
            id,
            layer: Layer::ConnectV4,
        }
    }

    #[test]
    fn in_sync_means_nothing_to_do() {
        let d = diff(&[spec(1), spec(2)], &[installed(2, 20), installed(1, 10)]);
        assert!(d.is_empty());
    }

    #[test]
    fn adds_missing_and_removes_stale() {
        let d = diff(&[spec(1), spec(3)], &[installed(1, 10), installed(2, 20)]);
        assert_eq!(d.add, vec![spec(3)]);
        assert_eq!(d.remove, vec![installed(2, 20)]);
    }

    #[test]
    fn empty_plan_removes_everything() {
        let d = diff(&[], &[installed(1, 10), installed(2, 20)]);
        assert!(d.add.is_empty());
        assert_eq!(d.remove.len(), 2);
    }

    #[test]
    fn fresh_install_adds_everything_once() {
        let d = diff(&[spec(1), spec(2), spec(1)], &[]);
        assert_eq!(d.add, vec![spec(1), spec(2)]);
        assert!(d.remove.is_empty());
    }

    #[test]
    fn duplicates_in_windows_are_removed() {
        let d = diff(&[spec(1)], &[installed(1, 10), installed(1, 11)]);
        assert!(d.add.is_empty());
        assert_eq!(d.remove, vec![installed(1, 11)]);
    }
}
