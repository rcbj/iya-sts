// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A map that is walked in the order its keys were first put, as Node's
//! `Map` is, and that a key is taken out of without touching the others.
//!
//! The order is seen: a search answers its entries in it, a listing pages
//! through it, and of two entries that hold one name the first answers. An
//! `IndexMap` keeps it, and closes the gap a removal leaves by moving every
//! row after it: a delete in a directory of a million people moved a
//! million. Here a row is filed under a number that only grows, so a
//! removal is one step down a tree.
//!
//! Every function is on the hot path (a request reads tens of rows) and
//! carries no span.

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// The map. A key put again keeps its place; one taken out and put again
/// goes last.
#[derive(Clone, Debug)]
pub struct Ordered<V> {
    at: HashMap<Arc<str>, u64>,
    rows: BTreeMap<u64, (Arc<str>, V)>,
    next: u64,
}

impl<V> Default for Ordered<V> {
    fn default() -> Self {
        Ordered {
            at: HashMap::new(),
            rows: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<V> Ordered<V> {
    /// Where a key stands: a number to sort by, not a count. A hot path:
    /// no span.
    pub fn place(&self, key: &str) -> Option<u64> {
        self.at.get(key).copied()
    }

    // Hot path: no span.
    pub fn get(&self, key: &str) -> Option<&V> {
        self.rows.get(self.at.get(key)?).map(|(_, v)| v)
    }

    // Hot path: no span.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.rows.get_mut(self.at.get(key)?).map(|(_, v)| v)
    }

    /// Up to `count` keys after a place, in order, and the last one's place:
    /// a walk that lets go of the map between its steps. A hot path: no
    /// span.
    pub fn page(
        &self,
        after: Option<u64>,
        count: usize,
    ) -> (Vec<String>, Option<u64>) {
        let from = after.map_or(0, |at| at.saturating_add(1));
        let mut last = None;
        let keys = self
            .rows
            .range(from..)
            .take(count)
            .map(|(at, (key, _))| {
                last = Some(*at);
                key.to_string()
            })
            .collect();
        (keys, last)
    }

    /// The place, the key and the row. A hot path: no span.
    pub fn get_full(&self, key: &str) -> Option<(u64, &str, &V)> {
        let at = *self.at.get(key)?;
        self.rows.get(&at).map(|(k, v)| (at, k.borrow(), v))
    }

    // Hot path: no span.
    pub fn contains_key(&self, key: &str) -> bool {
        self.at.contains_key(key)
    }

    /// Puts a row and answers the one it replaced. A hot path: no span.
    pub fn insert(&mut self, key: &str, row: V) -> Option<V> {
        if let Some(held) = self.get_mut(key) {
            return Some(std::mem::replace(held, row));
        }
        let key: Arc<str> = Arc::from(key);
        self.at.insert(key.clone(), self.next);
        self.rows.insert(self.next, (key, row));
        self.next += 1;
        None
    }

    /// Takes a row out, the others' order kept. A hot path: no span.
    pub fn remove(&mut self, key: &str) -> Option<V> {
        let at = self.at.remove(key)?;
        self.rows.remove(&at).map(|(_, v)| v)
    }

    // Hot path: no span.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    // Hot path: no span.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    // Hot path: no span.
    pub fn iter(&self) -> Iter<'_, V> {
        Iter(self.rows.values())
    }

    // Hot path: no span.
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.rows.values().map(|(k, _)| k.borrow())
    }

    // Hot path: no span.
    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> {
        self.rows.values().map(|(_, v)| v)
    }

    // Hot path: no span.
    pub fn clear(&mut self) {
        self.at.clear();
        self.rows.clear();
    }
}

/// The rows in their order.
pub struct Iter<'a, V>(
    std::collections::btree_map::Values<'a, u64, (Arc<str>, V)>,
);

impl<'a, V> Iterator for Iter<'a, V> {
    type Item = (&'a str, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, v)| (k.borrow(), v))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<'a, V> IntoIterator for &'a Ordered<V> {
    type Item = (&'a str, &'a V);
    type IntoIter = Iter<'a, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: AsRef<str>, V> FromIterator<(K, V)> for Ordered<V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(rows: T) -> Self {
        let mut out = Ordered::default();
        for (key, row) in rows {
            out.insert(key.as_ref(), row);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every order an `IndexMap` with `shift_remove` would have.
    #[test]
    fn it_is_walked_as_the_keys_were_first_put() {
        let mut ours: Ordered<u32> = Ordered::default();
        let mut theirs: indexmap::IndexMap<String, u32> =
            indexmap::IndexMap::new();
        let mut seed: u32 = 7;
        for step in 0..5_000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let key = format!("k{}", (seed >> 16) % 97);
            if (seed >> 8) % 3 == 0 {
                assert_eq!(ours.remove(&key), theirs.shift_remove(&key));
            } else {
                assert_eq!(ours.insert(&key, step), theirs.insert(key, step));
            }
            assert_eq!(ours.len(), theirs.len());
        }
        let walked: Vec<(&str, &u32)> =
            theirs.iter().map(|(k, v)| (k.as_str(), v)).collect();
        assert_eq!(ours.iter().collect::<Vec<_>>(), walked);
        assert!(ours.keys().eq(theirs.keys().map(String::as_str)));
        assert!(ours.values().eq(theirs.values()));
        for (key, row) in &theirs {
            assert_eq!(ours.get(key), Some(row));
        }
    }

    /// A removal costs what it costs among few rows, wherever the row is.
    /// The first are taken, where a map that closes the gap moves the most.
    #[test]
    fn a_removal_costs_the_same_among_many_rows() {
        const TAKEN: usize = 1_000;
        let cost = |rows: usize| {
            let mut ours: Ordered<usize> =
                (0..rows).map(|n| (format!("k{n}"), n)).collect();
            let first: Vec<String> =
                (0..TAKEN).map(|n| format!("k{n}")).collect();
            let from = std::time::Instant::now();
            for key in &first {
                assert!(ours.remove(key).is_some());
            }
            from.elapsed()
        };
        // The best of several, which a busy machine disturbs least.
        let best = |rows| (0..5).map(|_| cost(rows)).min().unwrap_or_default();
        let (few, many) = (best(2_000), best(200_000));
        assert!(
            many < few * 20,
            "{TAKEN} removals took {few:?} among 2,000 rows and {many:?} \
             among 200,000"
        );
    }
}
