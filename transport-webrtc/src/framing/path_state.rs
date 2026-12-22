// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Path-indexed transaction state and ordered, directly removable queues.

use std::hash::Hash;

use foldhash::{HashMap, HashSet};

/// Transaction lookup with a reverse index: forgetting a path visits only its transactions.
#[derive(Default)]
pub(super) struct PathChecks {
    by_txid: HashMap<[u8; 12], u32>,
    by_path: HashMap<u32, HashSet<[u8; 12]>>,
}

impl PathChecks {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn len(&self) -> usize {
        self.by_txid.len()
    }

    pub(super) fn get(&self, txid: &[u8; 12]) -> Option<&u32> {
        self.by_txid.get(txid)
    }

    pub(super) fn insert(&mut self, txid: [u8; 12], path: u32) {
        self.remove(&txid);
        self.by_txid.insert(txid, path);
        self.by_path.entry(path).or_default().insert(txid);
    }

    pub(super) fn remove(&mut self, txid: &[u8; 12]) -> Option<u32> {
        let path = self.by_txid.remove(txid)?;
        if let Some(ids) = self.by_path.get_mut(&path) {
            ids.remove(txid);
            if ids.is_empty() {
                self.by_path.remove(&path);
            }
        }
        Some(path)
    }

    pub(super) fn forget(&mut self, path: u32) {
        if let Some(ids) = self.by_path.remove(&path) {
            for txid in ids {
                self.by_txid.remove(&txid);
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.by_txid.clear();
        self.by_path.clear();
    }
}

struct Proof {
    path: u32,
    prev: Option<usize>,
    next: Option<usize>,
    path_prev: Option<usize>,
    path_next: Option<usize>,
}

/// FIFO entries have reusable slots and intrusive per-path indices, including repeated proofs of a path.
/// Removal unlinks only that path's entries and preserves every remaining entry's order.
#[derive(Default)]
pub(super) struct ProofQueue {
    slots: Vec<Option<Proof>>,
    free: Vec<usize>,
    by_path: HashMap<u32, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

impl ProofQueue {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub(super) fn contains(&self, path: &u32) -> bool {
        self.by_path.contains_key(path)
    }

    fn alloc_slot(&mut self, path: u32, prev: Option<usize>, next: Option<usize>) -> usize {
        let index = match self.free.pop() {
            Some(index) => index,
            None => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        let path_next = self.by_path.insert(path, index);
        self.slots[index] = Some(Proof {
            path,
            prev,
            next,
            path_prev: None,
            path_next,
        });
        if let Some(next_for_path) = path_next {
            if let Some(proof) = &mut self.slots[next_for_path] {
                proof.path_prev = Some(index);
            }
        }
        index
    }

    pub(super) fn push_front(&mut self, path: u32) {
        let head = self.head;
        let index = self.alloc_slot(path, None, head);
        if let Some(head) = head {
            if let Some(proof) = &mut self.slots[head] {
                proof.prev = Some(index);
            }
        } else {
            self.tail = Some(index);
        }
        self.head = Some(index);
        self.len += 1;
    }

    pub(super) fn push_back(&mut self, path: u32) {
        let tail = self.tail;
        let index = self.alloc_slot(path, tail, None);
        if let Some(tail) = tail {
            if let Some(proof) = &mut self.slots[tail] {
                proof.next = Some(index);
            }
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);
        self.len += 1;
    }

    /// Unlink a known occupied slot from the FIFO list; its per-path links are updated by the caller.
    fn unlink(&mut self, index: usize) -> Option<Proof> {
        let proof = self.slots[index].take()?;
        if let Some(prev) = proof.prev {
            if let Some(previous) = &mut self.slots[prev] {
                previous.next = proof.next;
            }
        } else {
            self.head = proof.next;
        }
        if let Some(next) = proof.next {
            if let Some(following) = &mut self.slots[next] {
                following.prev = proof.prev;
            }
        } else {
            self.tail = proof.prev;
        }
        self.free.push(index);
        self.len -= 1;
        Some(proof)
    }

    pub(super) fn pop_front(&mut self) -> Option<u32> {
        let index = self.head?;
        let proof = self.unlink(index)?;
        if let Some(prev) = proof.path_prev {
            if let Some(previous) = &mut self.slots[prev] {
                previous.path_next = proof.path_next;
            }
        } else if let Some(next) = proof.path_next {
            self.by_path.insert(proof.path, next);
        } else {
            self.by_path.remove(&proof.path);
        }
        if let Some(next) = proof.path_next {
            if let Some(following) = &mut self.slots[next] {
                following.path_prev = proof.path_prev;
            }
        }
        Some(proof.path)
    }

    pub(super) fn forget(&mut self, path: u32) {
        let mut cur = self.by_path.remove(&path);
        while let Some(index) = cur {
            cur = self.unlink(index).and_then(|proof| proof.path_next);
        }
    }

    pub(super) fn clear(&mut self) {
        self.slots.clear();
        self.free.clear();
        self.by_path.clear();
        self.head = None;
        self.tail = None;
        self.len = 0;
    }
}

pub(super) trait Keyed {
    type Key: Copy + Eq + Hash;

    fn key(&self) -> Self::Key;
}

struct Entry<T> {
    value: T,
    prev: Option<usize>,
    next: Option<usize>,
    key_prev: Option<usize>,
    key_next: Option<usize>,
}

/// FIFO queue with reusable slots and intrusive per-key indices.
/// Removing a key unlinks only that key's entries and preserves every remaining entry's order.
pub(super) struct IndexedQueue<T: Keyed> {
    slots: Vec<Option<Entry<T>>>,
    free: Vec<usize>,
    by_key: HashMap<T::Key, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

impl<T: Keyed> IndexedQueue<T> {
    pub(super) fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            by_key: HashMap::default(),
            head: None,
            tail: None,
            len: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn alloc_slot(&mut self, value: T, prev: Option<usize>, next: Option<usize>) -> usize {
        let key = value.key();
        let index = match self.free.pop() {
            Some(index) => index,
            None => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        let key_next = self.by_key.insert(key, index);
        self.slots[index] = Some(Entry {
            value,
            prev,
            next,
            key_prev: None,
            key_next,
        });
        if let Some(next_for_key) = key_next {
            if let Some(entry) = &mut self.slots[next_for_key] {
                entry.key_prev = Some(index);
            }
        }
        index
    }

    pub(super) fn push_back(&mut self, value: T) {
        let tail = self.tail;
        let index = self.alloc_slot(value, tail, None);
        if let Some(tail) = tail {
            if let Some(entry) = &mut self.slots[tail] {
                entry.next = Some(index);
            }
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);
        self.len += 1;
    }

    pub(super) fn push_front(&mut self, value: T) {
        let head = self.head;
        let index = self.alloc_slot(value, None, head);
        if let Some(head) = head {
            if let Some(entry) = &mut self.slots[head] {
                entry.prev = Some(index);
            }
        } else {
            self.tail = Some(index);
        }
        self.head = Some(index);
        self.len += 1;
    }

    /// Unlink a known occupied slot from the FIFO list; its per-key links are updated by the caller.
    fn unlink(&mut self, index: usize) -> Option<Entry<T>> {
        let entry = self.slots[index].take()?;
        if let Some(prev) = entry.prev {
            if let Some(previous) = &mut self.slots[prev] {
                previous.next = entry.next;
            }
        } else {
            self.head = entry.next;
        }
        if let Some(next) = entry.next {
            if let Some(following) = &mut self.slots[next] {
                following.prev = entry.prev;
            }
        } else {
            self.tail = entry.prev;
        }
        self.free.push(index);
        self.len -= 1;
        Some(entry)
    }

    pub(super) fn pop_front(&mut self) -> Option<T> {
        let index = self.head?;
        let entry = self.unlink(index)?;
        let key = entry.value.key();
        if let Some(prev) = entry.key_prev {
            if let Some(previous) = &mut self.slots[prev] {
                previous.key_next = entry.key_next;
            }
        } else if let Some(next) = entry.key_next {
            self.by_key.insert(key, next);
        } else {
            self.by_key.remove(&key);
        }
        if let Some(next) = entry.key_next {
            if let Some(following) = &mut self.slots[next] {
                following.key_prev = entry.key_prev;
            }
        }
        Some(entry.value)
    }

    pub(super) fn forget(&mut self, key: T::Key) {
        self.remove_key(key, |_| {});
    }

    pub(super) fn remove_key(&mut self, key: T::Key, mut on_removed: impl FnMut(T)) {
        let mut cur = self.by_key.remove(&key);
        while let Some(index) = cur {
            if let Some(entry) = self.unlink(index) {
                cur = entry.key_next;
                on_removed(entry.value);
            } else {
                break;
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.slots.clear();
        self.free.clear();
        self.by_key.clear();
        self.head = None;
        self.tail = None;
        self.len = 0;
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> IndexedQueueIter<'_, T> {
        IndexedQueueIter {
            slots: &self.slots,
            cur: self.head,
        }
    }
}

#[cfg(test)]
pub(super) struct IndexedQueueIter<'a, T> {
    slots: &'a [Option<Entry<T>>],
    cur: Option<usize>,
}

#[cfg(test)]
impl<'a, T> Iterator for IndexedQueueIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        let index = self.cur?;
        let entry = self.slots.get(index)?.as_ref()?;
        self.cur = entry.next;
        Some(&entry.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn checks_reassigned_removed_and_cleared_keep_both_indices_consistent() {
        let mut checks = PathChecks::new();
        checks.insert([1; 12], 10);
        checks.insert([2; 12], 10);
        checks.insert([3; 12], 20);
        checks.insert([1; 12], 20);
        checks.forget(10);
        assert_eq!(checks.get(&[1; 12]), Some(&20));
        assert_eq!(checks.get(&[2; 12]), None);
        assert_eq!(checks.get(&[3; 12]), Some(&20));
        assert_eq!(checks.remove(&[1; 12]), Some(20));
        assert_eq!(checks.remove(&[1; 12]), None);
        assert_eq!(checks.by_path[&20].len(), 1);
        checks.forget(20);
        assert_eq!(checks.len(), 0);
        assert!(checks.by_path.is_empty());
        checks.insert([1; 12], 10);
        checks.clear();
        assert!(checks.by_path.is_empty());
        checks.insert([1; 12], 20);
        checks.forget(10);
        assert_eq!(checks.get(&[1; 12]), Some(&20));
    }

    #[test]
    fn proofs_forget_duplicates_preserve_fifo_and_reuse_slots() {
        let mut queue = ProofQueue::new();
        for path in [1, 2, 1, 3, 2, 4, 1] {
            queue.push_back(path);
        }
        queue.forget(1);
        assert!(!queue.contains(&1));
        assert_eq!(queue.len(), 4);
        queue.push_back(5);
        queue.forget(4);
        assert_eq!(queue.pop_front(), Some(2));
        queue.forget(2);
        assert_eq!(queue.pop_front(), Some(3));
        assert_eq!(queue.pop_front(), Some(5));
        assert_eq!(queue.pop_front(), None);
        assert!(queue.is_empty());
        for _ in 0..1000 {
            queue.push_back(1);
            queue.forget(1);
        }
        assert_eq!(queue.slots.len(), 7, "forgotten slots never accumulate");
        queue.push_back(6);
        queue.clear();
        assert!(queue.is_empty());
        assert!(queue.by_path.is_empty());
        assert!(queue.slots.is_empty());
        queue.push_back(7);
        assert_eq!(queue.pop_front(), Some(7));
    }

    #[test]
    fn indexed_proofs_match_fifo_model_over_interleaved_updates() {
        let mut queue = ProofQueue::new();
        let mut model = VecDeque::new();
        for step in 0..1000_u32 {
            let path = step % 11;
            match step % 5 {
                0 => {
                    queue.forget(path);
                    model.retain(|queued| *queued != path);
                }
                1 => assert_eq!(queue.pop_front(), model.pop_front()),
                _ => {
                    queue.push_back(path);
                    model.push_back(path);
                }
            }
            assert_eq!(queue.len(), model.len());
            assert_eq!(queue.is_empty(), model.is_empty());
            for path in 0..11 {
                assert_eq!(queue.contains(&path), model.contains(&path));
            }
        }
        while let Some(path) = model.pop_front() {
            assert_eq!(queue.pop_front(), Some(path));
        }
        assert_eq!(queue.pop_front(), None);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Item {
        key: u32,
        seq: u32,
    }

    impl Keyed for Item {
        type Key = u32;

        fn key(&self) -> u32 {
            self.key
        }
    }

    #[test]
    fn queues_index_entries_intrusively_without_per_key_hash_sets() {
        let mut proofs = ProofQueue::new();
        proofs.push_back(7);
        let proof_index_entry = proofs.by_path.values().next().expect("indexed path");
        assert_eq!(
            std::mem::size_of_val(proof_index_entry),
            std::mem::size_of::<usize>(),
            "ProofQueue::by_path must store an intrusive head index, not a per-path HashSet"
        );

        let mut items = IndexedQueue::new();
        items.push_back(Item { key: 7, seq: 1 });
        let key_index_entry = items.by_key.values().next().expect("indexed key");
        assert_eq!(
            std::mem::size_of_val(key_index_entry),
            std::mem::size_of::<usize>(),
            "IndexedQueue::by_key must store an intrusive head index, not a per-key HashSet"
        );
    }

    #[test]
    fn indexed_queue_matches_fifo_model_with_push_front_back_pop_and_remove_key() {
        let mut queue = IndexedQueue::<Item>::new();
        let mut model = VecDeque::new();
        for step in 0..1000_u32 {
            let key = step % 9;
            let item = Item { key, seq: step };
            match step % 6 {
                0 => {
                    let mut removed = Vec::new();
                    queue.remove_key(key, |v| removed.push(v));
                    let mut expected = Vec::new();
                    model.retain(|v: &Item| {
                        if v.key == key {
                            expected.push(*v);
                            false
                        } else {
                            true
                        }
                    });
                    removed.sort_by_key(|v| v.seq);
                    expected.sort_by_key(|v| v.seq);
                    assert_eq!(removed, expected);
                }
                1 => assert_eq!(queue.pop_front(), model.pop_front()),
                2 => {
                    queue.push_front(item);
                    model.push_front(item);
                }
                _ => {
                    queue.push_back(item);
                    model.push_back(item);
                }
            }
            assert_eq!(queue.len(), model.len());
            assert_eq!(queue.is_empty(), model.is_empty());
            assert_eq!(
                queue.iter().copied().collect::<Vec<_>>(),
                model.iter().copied().collect::<Vec<_>>()
            );
        }
        while let Some(expected) = model.pop_front() {
            assert_eq!(queue.pop_front(), Some(expected));
        }
        assert_eq!(queue.pop_front(), None);
        assert!(queue.by_key.is_empty());

        let high_water = queue.slots.len();
        for seq in 0..200_u32 {
            queue.push_back(Item { key: 1, seq });
            queue.push_front(Item {
                key: 1,
                seq: seq + 1000,
            });
            queue.forget(1);
        }
        assert!(
            queue.slots.len() <= high_water.max(2),
            "forgotten slots must be reused"
        );
        queue.clear();
        assert!(queue.is_empty());
        assert!(queue.by_key.is_empty());
        assert!(queue.slots.is_empty());
    }
}
