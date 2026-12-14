use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::iter::FusedIterator;
use std::ops::Index;

pub use std::collections::{BTreeMap, BTreeSet};

/// Published fixed hasher identifier embedded in snapshots (`§2.5`, `§4.4`).
pub const HASHER_ID: &str = "siphash13-v1";

/// Fixed SipHash-1-3 key 0 (`"tine_std"`).
pub const HASH_KEY_0: u64 = 0x7469_6e65_5f73_7464;
/// Fixed SipHash-1-3 key 1 (`"v1_fixed"`).
pub const HASH_KEY_1: u64 = 0x7631_5f66_6978_6564;

/// Pure safe Rust SipHash-1-3 with fixed keys for deterministic cross-platform hashing.
#[derive(Debug, Clone)]
pub struct FixedHasher {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    length: usize,
    tail: u64,
    ntail: usize,
}

impl Default for FixedHasher {
    fn default() -> Self {
        Self::new_with_keys(HASH_KEY_0, HASH_KEY_1)
    }
}

impl FixedHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            v0: k0 ^ 0x736f_6d65_7073_6575,
            v1: k1 ^ 0x646f_7261_6e64_6f6d,
            v2: k0 ^ 0x6c79_6765_6e65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            length: 0,
            tail: 0,
            ntail: 0,
        }
    }

    #[inline]
    fn sipround(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);

        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;

        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;

        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    #[inline]
    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        self.sipround();
        self.v0 ^= m;
    }

    pub fn hash_one<T: Hash + ?Sized>(val: &T) -> u64 {
        let mut h = Self::default();
        val.hash(&mut h);
        h.finish()
    }
}

impl Hasher for FixedHasher {
    fn finish(&self) -> u64 {
        let mut copy = self.clone();
        let b: u64 = ((copy.length as u64) << 56) | copy.tail;
        copy.v3 ^= b;
        copy.sipround();
        copy.v0 ^= b;
        copy.v2 ^= 0xff;
        copy.sipround();
        copy.sipround();
        copy.sipround();
        copy.v0 ^ copy.v1 ^ copy.v2 ^ copy.v3
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut i = 0;
        self.length = self.length.wrapping_add(bytes.len());

        if self.ntail > 0 {
            while i < bytes.len() && self.ntail < 8 {
                self.tail |= (bytes[i] as u64) << (self.ntail * 8);
                self.ntail += 1;
                i += 1;
            }
            if self.ntail == 8 {
                let m = self.tail;
                self.tail = 0;
                self.ntail = 0;
                self.compress(m);
            }
        }

        while i + 8 <= bytes.len() {
            let chunk = u64::from_le_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
                bytes[i + 4],
                bytes[i + 5],
                bytes[i + 6],
                bytes[i + 7],
            ]);
            self.compress(chunk);
            i += 8;
        }

        while i < bytes.len() {
            self.tail |= (bytes[i] as u64) << (self.ntail * 8);
            self.ntail += 1;
            i += 1;
        }
    }
}

/// `BuildHasher` producing [`FixedHasher`].
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedBuildHasher;

impl BuildHasher for FixedBuildHasher {
    type Hasher = FixedHasher;

    fn build_hasher(&self) -> Self::Hasher {
        let _ = (HASH_KEY_0, HASH_KEY_1);
        FixedHasher::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Empty,
    Occupied(usize),
    Tombstone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry<K, V> {
    hash: u64,
    key: K,
    value: V,
}

/// Deterministic `HashMap` with fixed SipHash-1-3 hashing and predictable
/// dense-entry iteration order across all platforms and `tine_vm`.
#[derive(Clone)]
pub struct HashMap<K, V> {
    entries: Vec<Entry<K, V>>,
    buckets: Vec<Bucket>,
    tombstones: usize,
}

impl<K, V> Default for HashMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> HashMap<K, V> {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            buckets: Vec::new(),
            tombstones: 0,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let mut map = Self::new();
        if capacity > 0 {
            let min_buckets = (capacity / 3)
                .saturating_mul(4)
                .saturating_add(((capacity % 3) * 4) / 3)
                .saturating_add(1);
            let max_pow2 = 1usize << (usize::BITS - 1);
            let bucket_cap = min_buckets
                .checked_next_power_of_two()
                .unwrap_or(max_pow2)
                .max(8);
            map.buckets = vec![Bucket::Empty; bucket_cap];
            map.entries.reserve(capacity);
        }
        map
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.buckets.fill(Bucket::Empty);
        self.tombstones = 0;
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|e| (&e.key, &e.value))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.entries.iter_mut().map(|e| (&e.key, &mut e.value))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|e| &e.key)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|e| &e.value)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.entries.iter_mut().map(|e| &mut e.value)
    }

    pub fn into_keys(self) -> impl Iterator<Item = K> {
        self.entries.into_iter().map(|e| e.key)
    }

    pub fn into_values(self) -> impl Iterator<Item = V> {
        self.entries.into_iter().map(|e| e.value)
    }
}

impl<K: Eq + Hash, V> HashMap<K, V> {
    fn rehash(&mut self, new_bucket_len: usize) {
        let max_pow2 = 1usize << (usize::BITS - 1);
        let cap = new_bucket_len
            .max(8)
            .checked_next_power_of_two()
            .unwrap_or(max_pow2);
        self.buckets = vec![Bucket::Empty; cap];
        self.tombstones = 0;
        let mask = cap - 1;
        for (entry_idx, entry) in self.entries.iter().enumerate() {
            let mut slot = (entry.hash as usize) & mask;
            loop {
                match self.buckets[slot] {
                    Bucket::Empty => {
                        self.buckets[slot] = Bucket::Occupied(entry_idx);
                        break;
                    }
                    Bucket::Occupied(_) | Bucket::Tombstone => {
                        slot = (slot + 1) & mask;
                    }
                }
            }
        }
    }

    fn ensure_capacity_for_insert(&mut self) {
        if self.buckets.is_empty() {
            self.rehash(8);
            return;
        }
        let used = self
            .entries
            .len()
            .saturating_add(self.tombstones)
            .saturating_add(1);
        if used.saturating_mul(4) >= self.buckets.len().saturating_mul(3) {
            let target = if self
                .entries
                .len()
                .saturating_add(1)
                .saturating_mul(4)
                >= self.buckets.len().saturating_mul(3)
            {
                self.buckets.len().saturating_mul(2)
            } else {
                self.buckets.len()
            };
            self.rehash(target);
        }
    }

    fn find_bucket<Q>(&self, key: &Q, hash: u64) -> Option<(usize, usize)>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        if self.buckets.is_empty() {
            return None;
        }
        let mask = self.buckets.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            match self.buckets[slot] {
                Bucket::Empty => return None,
                Bucket::Tombstone => {
                    slot = (slot + 1) & mask;
                }
                Bucket::Occupied(entry_idx) => {
                    let e = &self.entries[entry_idx];
                    if e.hash == hash && e.key.borrow() == key {
                        return Some((slot, entry_idx));
                    }
                    slot = (slot + 1) & mask;
                }
            }
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.ensure_capacity_for_insert();
        let hash = FixedHasher::hash_one(&key);
        let mask = self.buckets.len() - 1;
        let mut slot = (hash as usize) & mask;
        let mut first_tombstone: Option<usize> = None;
        loop {
            match self.buckets[slot] {
                Bucket::Empty => {
                    let target_slot = first_tombstone.unwrap_or(slot);
                    if first_tombstone.is_some() {
                        self.tombstones -= 1;
                    }
                    let entry_idx = self.entries.len();
                    self.entries.push(Entry { hash, key, value });
                    self.buckets[target_slot] = Bucket::Occupied(entry_idx);
                    return None;
                }
                Bucket::Tombstone => {
                    if first_tombstone.is_none() {
                        first_tombstone = Some(slot);
                    }
                    slot = (slot + 1) & mask;
                }
                Bucket::Occupied(entry_idx) => {
                    let entry = &mut self.entries[entry_idx];
                    if entry.hash == hash && entry.key == key {
                        return Some(std::mem::replace(&mut entry.value, value));
                    }
                    slot = (slot + 1) & mask;
                }
            }
        }
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let hash = FixedHasher::hash_one(key);
        self.find_bucket(key, hash)
            .map(|(_, idx)| &self.entries[idx].value)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let hash = FixedHasher::hash_one(key);
        self.find_bucket(key, hash)
            .map(|(_, idx)| &mut self.entries[idx].value)
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.get(key).is_some()
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let hash = FixedHasher::hash_one(key);
        let (slot, entry_idx) = self.find_bucket(key, hash)?;
        self.buckets[slot] = Bucket::Tombstone;
        self.tombstones += 1;
        let removed = self.entries.swap_remove(entry_idx);
        if entry_idx < self.entries.len() {
            let moved_hash = self.entries[entry_idx].hash;
            let last_idx = self.entries.len();
            let mask = self.buckets.len() - 1;
            let mut s = (moved_hash as usize) & mask;
            loop {
                if let Bucket::Occupied(idx) = self.buckets[s]
                    && idx == last_idx
                {
                    self.buckets[s] = Bucket::Occupied(entry_idx);
                    break;
                }
                s = (s + 1) & mask;
            }
        }
        Some(removed.value)
    }

    pub fn entry(&mut self, key: K) -> MapEntry<'_, K, V> {
        let hash = FixedHasher::hash_one(&key);
        if let Some((_, idx)) = self.find_bucket(&key, hash) {
            MapEntry::Occupied(OccupiedEntry { map: self, idx })
        } else {
            MapEntry::Vacant(VacantEntry { map: self, key })
        }
    }
}

pub enum MapEntry<'a, K, V> {
    Occupied(OccupiedEntry<'a, K, V>),
    Vacant(VacantEntry<'a, K, V>),
}

pub struct OccupiedEntry<'a, K, V> {
    map: &'a mut HashMap<K, V>,
    idx: usize,
}

pub struct VacantEntry<'a, K, V> {
    map: &'a mut HashMap<K, V>,
    key: K,
}

impl<'a, K: Eq + Hash, V> OccupiedEntry<'a, K, V> {
    pub fn get(&self) -> &V {
        &self.map.entries[self.idx].value
    }

    pub fn get_mut(&mut self) -> &mut V {
        &mut self.map.entries[self.idx].value
    }

    pub fn into_mut(self) -> &'a mut V {
        &mut self.map.entries[self.idx].value
    }

    pub fn insert(&mut self, value: V) -> V {
        std::mem::replace(&mut self.map.entries[self.idx].value, value)
    }
}

impl<'a, K: Eq + Hash, V> VacantEntry<'a, K, V> {
    pub fn insert(self, value: V) -> &'a mut V {
        self.map.insert(self.key, value);
        let idx = self.map.entries.len() - 1;
        &mut self.map.entries[idx].value
    }
}

impl<'a, K: Eq + Hash, V> MapEntry<'a, K, V> {
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            MapEntry::Occupied(o) => o.into_mut(),
            MapEntry::Vacant(v) => v.insert(default),
        }
    }

    pub fn or_insert_with<F: FnOnce() -> V>(self, default: F) -> &'a mut V {
        match self {
            MapEntry::Occupied(o) => o.into_mut(),
            MapEntry::Vacant(v) => v.insert(default()),
        }
    }

    pub fn and_modify<F: FnOnce(&mut V)>(mut self, f: F) -> Self {
        if let MapEntry::Occupied(ref mut o) = self {
            f(o.get_mut());
        }
        self
    }
}

impl<'a, K: Eq + Hash, V: Default> MapEntry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        match self {
            MapEntry::Occupied(o) => o.into_mut(),
            MapEntry::Vacant(v) => v.insert(V::default()),
        }
    }
}

impl<K: Eq + Hash, Q: Eq + Hash + ?Sized, V> Index<&Q> for HashMap<K, V>
where
    K: Borrow<Q>,
{
    type Output = V;

    fn index(&self, key: &Q) -> &Self::Output {
        self.get(key).expect("no entry found for key")
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for HashMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: Eq + Hash, V: PartialEq> PartialEq for HashMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}

impl<K: Eq + Hash, V: Eq> Eq for HashMap<K, V> {}

impl<K: Eq + Hash, V> FromIterator<(K, V)> for HashMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let iter = iter.into_iter();
        let (low, _) = iter.size_hint();
        let mut map = Self::with_capacity(low);
        for (k, v) in iter {
            map.insert(k, v);
        }
        map
    }
}

impl<K: Eq + Hash, V> Extend<(K, V)> for HashMap<K, V> {
    fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, iter: T) {
        for (k, v) in iter {
            self.insert(k, v);
        }
    }
}

#[derive(Debug, Clone)]
pub struct MapIntoIter<K, V> {
    inner: std::vec::IntoIter<Entry<K, V>>,
}

impl<K, V> Iterator for MapIntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|e| (e.key, e.value))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for MapIntoIter<K, V> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<K, V> FusedIterator for MapIntoIter<K, V> {}

#[derive(Debug)]
pub struct MapIter<'a, K, V> {
    inner: std::slice::Iter<'a, Entry<K, V>>,
}

impl<K, V> Clone for MapIter<'_, K, V> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|e| (&e.key, &e.value))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for MapIter<'_, K, V> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<K, V> FusedIterator for MapIter<'_, K, V> {}

impl<K, V> IntoIterator for HashMap<K, V> {
    type Item = (K, V);
    type IntoIter = MapIntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        MapIntoIter {
            inner: self.entries.into_iter(),
        }
    }
}

impl<'a, K, V> IntoIterator for &'a HashMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = MapIter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        MapIter {
            inner: self.entries.iter(),
        }
    }
}

impl<K: Serialize + Eq + Hash, V: Serialize> Serialize for HashMap<K, V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.entries.serialize(serializer)
    }
}

impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>> Deserialize<'de> for HashMap<K, V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let entries = Vec::<Entry<K, V>>::deserialize(deserializer)?;
        let mut map = Self::with_capacity(entries.len());
        for e in entries {
            map.insert(e.key, e.value);
        }
        Ok(map)
    }
}

/// Deterministic `HashSet` backed by [`HashMap`].
#[derive(Clone, Serialize, Deserialize)]
pub struct HashSet<T: Eq + Hash> {
    map: HashMap<T, ()>,
}

impl<T: Eq + Hash> Default for HashSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Eq + Hash> HashSet<T> {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            map: HashMap::with_capacity(cap),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }

    pub fn insert(&mut self, value: T) -> bool {
        self.map.insert(value, ()).is_none()
    }

    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.map.contains_key(value)
    }

    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.map.remove(value).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.map.keys()
    }

    /// Visits values representing the union, i.e., all values in `self` followed by values in `other` not in `self`.
    pub fn union<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a T> {
        self.iter().chain(other.difference(self))
    }

    /// Visits values representing the intersection, iterating the smaller set first (tie-breaking on `self`).
    pub fn intersection<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a T> {
        let (small, large) = if self.len() <= other.len() {
            (self, other)
        } else {
            (other, self)
        };
        small.iter().filter(move |item| large.contains(*item))
    }

    /// Visits values representing the difference, i.e., values in `self` that are not in `other`.
    pub fn difference<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a T> {
        self.iter().filter(move |item| !other.contains(*item))
    }

    /// Visits values representing the symmetric difference, i.e., `self.difference(other)` followed by `other.difference(self)`.
    pub fn symmetric_difference<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a T> {
        self.difference(other).chain(other.difference(self))
    }
}

impl<T: fmt::Debug + Eq + Hash> fmt::Debug for HashSet<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<T: Eq + Hash> PartialEq for HashSet<T> {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl<T: Eq + Hash> Eq for HashSet<T> {}

impl<T: Eq + Hash> FromIterator<T> for HashSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let iter = iter.into_iter();
        let (low, _) = iter.size_hint();
        let mut set = Self::with_capacity(low);
        for v in iter {
            set.insert(v);
        }
        set
    }
}

impl<T: Eq + Hash> Extend<T> for HashSet<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for v in iter {
            self.insert(v);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SetIntoIter<T> {
    inner: std::vec::IntoIter<Entry<T, ()>>,
}

impl<T> Iterator for SetIntoIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|e| e.key)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> ExactSizeIterator for SetIntoIter<T> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<T> FusedIterator for SetIntoIter<T> {}

#[derive(Debug)]
pub struct SetIter<'a, T> {
    inner: std::slice::Iter<'a, Entry<T, ()>>,
}

impl<T> Clone for SetIter<'_, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<'a, T> Iterator for SetIter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|e| &e.key)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> ExactSizeIterator for SetIter<'_, T> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<T> FusedIterator for SetIter<'_, T> {}

impl<T: Eq + Hash> IntoIterator for HashSet<T> {
    type Item = T;
    type IntoIter = SetIntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        SetIntoIter {
            inner: self.map.entries.into_iter(),
        }
    }
}

impl<'a, T: Eq + Hash> IntoIterator for &'a HashSet<T> {
    type Item = &'a T;
    type IntoIter = SetIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        SetIter {
            inner: self.map.entries.iter(),
        }
    }
}
