use crate::error::{Error, Result};
use crate::name::{utf16, Name};
use crate::regf::{CellOffset, Hive, KEY_FLAG_SYMLINK};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

/// Value type of a symbolic link target.
pub const REG_LINK: u32 = 6;
const REG_DWORD: u32 = 4;
const LINK_VALUE: &str = "SymbolicLinkValue";

const MAX_KEY_NAME: usize = 256;
const MAX_VALUE_NAME: usize = 16383;
const MAX_DEPTH: u16 = 512;
const MAX_LINK_HOPS: u32 = 64;

pub(crate) const NO_CELL: CellOffset = u32::MAX;
const NO_KEY: u32 = u32::MAX;

/// Change kinds; the bits equal the `REG_NOTIFY_CHANGE_*` filter bits.
pub mod notify {
    /// A subkey was created, deleted or renamed.
    pub const NAME: u32 = 1;
    /// Key attributes changed (explicit last-write time).
    pub const ATTRIBUTES: u32 = 2;
    /// A value was set or deleted.
    pub const LAST_SET: u32 = 4;
    /// The security descriptor changed.
    pub const SECURITY: u32 = 8;
}

/// Index of a key in the registry's key table. Ids are never reused, so an id
/// of a deleted key keeps failing with [`Error::KeyDeleted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Created,
    OpenedExisting,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CreateOptions<'a> {
    pub volatile: bool,
    /// Create a symbolic link key; set its target with [`Registry::set_link_target`].
    pub link: bool,
    /// If the path names an existing link, open the link rather than its target.
    pub open_link: bool,
    pub class: Option<&'a [u16]>,
    /// Self-relative descriptor. Copied from the parent when `None`.
    pub security: Option<&'a [u8]>,
}

/// Lengths are in bytes, as in `KEY_FULL_INFORMATION`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub name: Vec<u16>,
    pub class: Vec<u16>,
    /// Windows FILETIME.
    pub last_write: u64,
    pub subkeys: u32,
    pub max_subkey_name_len: u32,
    pub max_subkey_class_len: u32,
    pub values: u32,
    pub max_value_name_len: u32,
    pub max_value_data_len: u32,
    pub volatile: bool,
    pub link: bool,
    pub hive_root: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubkeyInfo {
    pub name: Vec<u16>,
    pub class: Vec<u16>,
    pub last_write: u64,
}

/// With 0 for all that a [`SubkeyInfo`] does not say.
impl From<SubkeyInfo> for KeyInfo {
    fn from(s: SubkeyInfo) -> KeyInfo {
        KeyInfo {
            name: s.name,
            class: s.class,
            last_write: s.last_write,
            subkeys: 0,
            max_subkey_name_len: 0,
            max_subkey_class_len: 0,
            values: 0,
            max_value_name_len: 0,
            max_value_data_len: 0,
            volatile: false,
            link: false,
            hive_root: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value<'a> {
    pub name: Vec<u16>,
    pub ty: u32,
    pub data: Cow<'a, [u8]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Child {
    Cell(CellOffset),
    Key(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueRef {
    Cell(CellOffset),
    Own(u32),
}

pub(crate) struct OwnValue {
    pub name: Vec<u16>,
    pub ty: u32,
    pub data: Vec<u8>,
}

pub(crate) const DIRTY_META: u8 = 1;
pub(crate) const DIRTY_VALUES: u8 = 2;
pub(crate) const DIRTY_CHILDREN: u8 = 4;

pub(crate) struct Key {
    pub parent: u32,
    pub hive: u32,
    /// Cell in the pristine hive, or `NO_CELL` for keys that only exist here.
    pub base: CellOffset,
    pub depth: u16,
    pub deleted: bool,
    /// Gone with its hive; `deleted` is set as well.
    pub unloaded: bool,
    pub volatile: bool,
    pub link: bool,
    pub dirty: u8,
    pub last_write: u64,
    pub name: Vec<u16>,
    pub class: Vec<u16>,
    /// `None`: use the pristine hive's descriptor.
    pub security: Option<Vec<u8>>,
    /// Always sorted by upcased name.
    pub children: Vec<Child>,
    /// In creation order, which is the order NT enumerates.
    pub values: Vec<ValueRef>,
    /// Per notify bit: changes to this key, and to this key or any descendant.
    own_changes: [u64; 4],
    tree_changes: [u64; 4],
}

pub(crate) struct Mount {
    pub base: Option<Hive>,
    pub root: u32,
    pub changes: u64,
}

/// The registry tree. All cross references are indices into the tables below.
pub struct Registry {
    pub(crate) keys: Vec<Key>,
    pub(crate) values: Vec<OwnValue>,
    free_values: Vec<u32>,
    /// Slot 0 is the built-in memory-only hive holding `\REGISTRY`.
    pub(crate) mounts: Vec<Option<Mount>>,
    generation: u64,
}

enum Walk {
    Found(u32),
    Missing { parent: u32, name: Vec<u16> },
    /// The child at `index` has to be taken from the hive first.
    Load { parent: u32, index: usize },
}

fn filetime_now() -> u64 {
    const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    UNIX_EPOCH_AS_FILETIME + (since.as_nanos() / 100) as u64
}

fn index_u32(len: usize) -> Result<u32> {
    u32::try_from(len)
        .ok()
        .filter(|&i| i != NO_KEY)
        .ok_or(Error::InsufficientResources)
}

fn split_path(path: &[u16]) -> impl DoubleEndedIterator<Item = &[u16]> {
    path.split(|&c| c == b'\\' as u16).filter(|c| !c.is_empty())
}

impl Key {
    pub fn new(parent: u32, hive: u32, depth: u16, name: Vec<u16>, volatile: bool) -> Key {
        Key {
            parent,
            hive,
            base: NO_CELL,
            depth,
            deleted: false,
            unloaded: false,
            volatile,
            link: false,
            dirty: 0,
            last_write: 0,
            name,
            class: Vec::new(),
            security: None,
            children: Vec::new(),
            values: Vec::new(),
            own_changes: [0; 4],
            tree_changes: [0; 4],
        }
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// `\REGISTRY`
    pub const ROOT: KeyId = KeyId(0);

    /// A registry holding only `\REGISTRY` and the keys below it that hives are mounted in: those of
    /// the machine, of users, and of programs (`A`).
    pub fn new() -> Registry {
        let mut root = Key::new(NO_KEY, 0, 0, utf16("REGISTRY"), true);
        root.last_write = filetime_now();
        let mut reg = Registry {
            keys: vec![root],
            values: Vec::new(),
            free_values: Vec::new(),
            mounts: vec![Some(Mount {
                base: None,
                root: 0,
                changes: 0,
            })],
            generation: 0,
        };
        for name in ["A", "MACHINE", "USER"] {
            let id = reg.keys.len() as u32;
            let mut key = Key::new(0, 0, 1, utf16(name), true);
            key.last_write = filetime_now();
            reg.keys.push(key);
            reg.keys[0].children.push(Child::Key(id));
        }
        reg
    }

    // ---- table access -------------------------------------------------

    fn live(&self, id: KeyId) -> Result<&Key> {
        match self.keys.get(id.0 as usize) {
            None => Err(Error::InvalidKeyId),
            Some(k) if k.unloaded => Err(Error::HiveUnloaded),
            Some(k) if k.deleted => Err(Error::KeyDeleted),
            Some(k) => Ok(k),
        }
    }

    pub(crate) fn key(&self, i: u32) -> &Key {
        &self.keys[i as usize]
    }

    fn key_mut(&mut self, i: u32) -> &mut Key {
        &mut self.keys[i as usize]
    }

    pub(crate) fn hive(&self, hive: u32) -> Result<&Hive> {
        self.mounts
            .get(hive as usize)
            .and_then(|m| m.as_ref()?.base.as_ref())
            .ok_or(Error::Corrupt)
    }

    pub(crate) fn child_name(&self, hive: u32, child: Child) -> Result<Name<'_>> {
        match child {
            Child::Key(i) => Ok(Name::Units(&self.key(i).name)),
            Child::Cell(c) => Ok(self.hive(hive)?.key(c)?.name),
        }
    }

    pub(crate) fn find_child(&self, key: &Key, name: &[u16]) -> std::result::Result<usize, usize> {
        let name = Name::Units(name);
        key.children.binary_search_by(|&c| {
            // Every child cell was decoded when the list was built.
            self.child_name(key.hive, c)
                .map_or(Ordering::Less, |n| n.cmp_ci(&name))
        })
    }

    fn value_name(&self, hive: u32, value: ValueRef) -> Result<Name<'_>> {
        match value {
            ValueRef::Own(i) => Ok(Name::Units(&self.values[i as usize].name)),
            ValueRef::Cell(c) => Ok(self.hive(hive)?.value(c)?.name),
        }
    }

    fn find_value(&self, key: &Key, name: &[u16]) -> Option<usize> {
        let name = Name::Units(name);
        key.values
            .iter()
            .position(|&v| self.value_name(key.hive, v).is_ok_and(|n| n.eq_ci(&name)))
    }

    pub(crate) fn read_value(&self, hive: u32, value: ValueRef) -> Result<Value<'_>> {
        match value {
            ValueRef::Own(i) => {
                let v = &self.values[i as usize];
                Ok(Value {
                    name: v.name.clone(),
                    ty: v.ty,
                    data: Cow::Borrowed(&v.data),
                })
            }
            ValueRef::Cell(c) => {
                let hive = self.hive(hive)?;
                let v = hive.value(c)?;
                Ok(Value {
                    name: v.name.to_vec(),
                    ty: v.ty,
                    data: hive.value_data(&v)?,
                })
            }
        }
    }

    pub(crate) fn read_security<'a>(&'a self, key: &'a Key) -> Result<&'a [u8]> {
        match &key.security {
            Some(s) => Ok(s),
            None if key.base == NO_CELL => Ok(&[]),
            None => {
                let hive = self.hive(key.hive)?;
                hive.security(&hive.key(key.base)?)
            }
        }
    }

    pub(crate) fn alloc_value(&mut self, v: OwnValue) -> Result<ValueRef> {
        if let Some(i) = self.free_values.pop() {
            self.values[i as usize] = v;
            return Ok(ValueRef::Own(i));
        }
        let i = index_u32(self.values.len())?;
        self.values.push(v);
        Ok(ValueRef::Own(i))
    }

    fn free_value(&mut self, v: ValueRef) {
        if let ValueRef::Own(i) = v {
            self.values[i as usize] = OwnValue {
                name: Vec::new(),
                ty: 0,
                data: Vec::new(),
            };
            self.free_values.push(i);
        }
    }

    pub(crate) fn push_key(&mut self, key: Key) -> Result<u32> {
        if key.depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let i = index_u32(self.keys.len())?;
        self.keys.push(key);
        Ok(i)
    }

    // ---- pristine hive access -----------------------------------------

    /// Decodes a hive key into table form. Subkeys and values whose own cell
    /// is damaged are left out.
    pub(crate) fn load_key(
        &self,
        hive_id: u32,
        cell: CellOffset,
        parent: u32,
        depth: u16,
    ) -> Result<Key> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let hive = self.hive(hive_id)?;
        let node = hive.key(cell)?;
        let mut children = Vec::new();
        for c in hive.subkeys(&node)? {
            // Requiring the back pointer to match gives every cell a single
            // parent, which rules out cycles.
            if let Ok(k) = hive.key(c) {
                if k.parent == cell && c != hive.root() {
                    children.push((k.name, c));
                }
            }
        }
        if !children.is_sorted_by(|a, b| a.0.cmp_ci(&b.0).is_lt()) {
            children.sort_by(|a, b| a.0.cmp_ci(&b.0));
            children.dedup_by(|a, b| a.0.eq_ci(&b.0));
        }
        let mut values = hive.values(&node)?;
        values.retain(|&v| hive.value(v).is_ok());

        let mut key = Key::new(parent, hive_id, depth, node.name.to_vec(), false);
        key.base = cell;
        key.link = node.flags & KEY_FLAG_SYMLINK != 0;
        key.last_write = node.last_write;
        key.class = hive.class(&node)?;
        key.children = children.into_iter().map(|(_, c)| Child::Cell(c)).collect();
        key.values = values.into_iter().map(ValueRef::Cell).collect();
        Ok(key)
    }

    pub(crate) fn materialise(&mut self, parent: u32, index: usize) -> Result<u32> {
        let p = self.key(parent);
        match p.children[index] {
            Child::Key(i) => Ok(i),
            Child::Cell(c) => {
                let key = self.load_key(p.hive, c, parent, p.depth + 1)?;
                let i = self.push_key(key)?;
                self.key_mut(parent).children[index] = Child::Key(i);
                Ok(i)
            }
        }
    }

    // ---- change tracking ----------------------------------------------

    fn changed(&mut self, i: u32, kind: u32, persistent: bool) {
        let bit = kind.trailing_zeros() as usize;
        self.generation += 1;
        self.key_mut(i).own_changes[bit] += 1;
        let mut at = i;
        while at != NO_KEY {
            let k = self.key_mut(at);
            k.tree_changes[bit] += 1;
            at = k.parent;
        }
        let hive = self.key(i).hive;
        if let (true, Some(Some(m))) = (persistent, self.mounts.get_mut(hive as usize)) {
            m.changes += 1;
        }
    }

    fn modified(&mut self, i: u32, dirty: u8, kind: u32) {
        let k = self.key_mut(i);
        k.last_write = filetime_now();
        let persistent = !k.volatile;
        if persistent {
            k.dirty |= dirty;
        }
        self.changed(i, kind, persistent);
    }

    /// Records that `parent` gained, lost or renamed a child.
    fn child_list_modified(&mut self, parent: u32, child_volatile: bool) {
        if child_volatile {
            self.key_mut(parent).last_write = filetime_now();
            self.changed(parent, notify::NAME, false);
        } else {
            self.modified(parent, DIRTY_CHILDREN, notify::NAME);
        }
    }

    /// Increases whenever anything in the registry changes.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of changes so far matching `filter` ([`notify`] bits) on `key`,
    /// or on `key` and everything below it. A watcher is due when the count
    /// differs from the one it armed with, or when this returns `KeyDeleted`.
    pub fn change_count(&self, key: KeyId, filter: u32, subtree: bool) -> Result<u64> {
        let k = self.live(key)?;
        let counts = if subtree {
            &k.tree_changes
        } else {
            &k.own_changes
        };
        Ok((0..4)
            .filter(|b| filter >> b & 1 != 0)
            .map(|b| counts[b])
            .sum())
    }

    /// Number of changes to non-volatile data in the hive containing `key`.
    /// Compare with the value at the last save to see whether a flush is due.
    pub fn hive_change_count(&self, key: KeyId) -> Result<u64> {
        let hive = self.live(key)?.hive;
        Ok(self.mounts[hive as usize].as_ref().map_or(0, |m| m.changes))
    }

    // ---- path resolution ----------------------------------------------

    fn walk(&mut self, base: Option<KeyId>, path: &[u16], open_link: bool) -> Result<Walk> {
        loop {
            match self.look(base, path, open_link)? {
                Walk::Load { parent, index } => self.materialise(parent, index)?,
                end => return Ok(end),
            };
        }
    }

    /// Walks as far as the table of keys goes.
    fn look(&self, base: Option<KeyId>, path: &[u16], open_link: bool) -> Result<Walk> {
        let absolute = path.first() == Some(&(b'\\' as u16));
        // What is left of the path, from the last link on.
        let mut target: Vec<u16>;
        let mut todo = split_path(path).peekable();
        let mut cur = match base {
            Some(id) => {
                self.live(id)?;
                if absolute {
                    return Err(Error::InvalidName);
                }
                id.0
            }
            None => {
                if !absolute {
                    return Err(Error::InvalidName);
                }
                self.enter_root(&mut todo)?
            }
        };
        let mut hops = 0;
        while let Some(name) = todo.next() {
            if name.len() > MAX_KEY_NAME {
                return Err(Error::NameTooLong);
            }
            let Ok(index) = self.find_child(self.key(cur), name) else {
                if todo.peek().is_none() {
                    return Ok(Walk::Missing { parent: cur, name: name.to_vec() });
                }
                return Err(Error::NotFound);
            };
            cur = match self.key(cur).children[index] {
                Child::Key(i) => i,
                Child::Cell(_) => return Ok(Walk::Load { parent: cur, index }),
            };
            if self.key(cur).link && !(open_link && todo.peek().is_none()) {
                hops += 1;
                if hops > MAX_LINK_HOPS {
                    return Err(Error::TooManyLinks);
                }
                let mut to = self.link_target_of(cur)?;
                if to.first() != Some(&(b'\\' as u16)) {
                    return Err(Error::NotFound);
                }
                for name in todo {
                    to.push(b'\\' as u16);
                    to.extend_from_slice(name);
                }
                target = to;
                todo = split_path(&target).peekable();
                cur = self.enter_root(&mut todo)?;
            }
        }
        Ok(Walk::Found(cur))
    }

    fn enter_root<'a>(&self, todo: &mut impl Iterator<Item = &'a [u16]>) -> Result<u32> {
        let first = todo.next().ok_or(Error::InvalidName)?;
        if Name::Units(first).eq_ci(&Name::Units(&self.key(0).name)) {
            Ok(0)
        } else {
            Err(Error::NotFound)
        }
    }

    fn link_target_of(&self, i: u32) -> Result<Vec<u16>> {
        let key = self.key(i);
        let v = self
            .find_value(key, &utf16(LINK_VALUE))
            .ok_or(Error::NotFound)?;
        let v = self.read_value(key.hive, key.values[v])?;
        if v.ty != REG_LINK {
            return Err(Error::NotFound);
        }
        let mut target = Name::Utf16Le(&v.data).to_vec();
        while target.last() == Some(&0) {
            target.pop();
        }
        Ok(target)
    }

    /// Opens `path`, which is absolute (`\REGISTRY\...`) when `base` is `None`
    /// and relative otherwise. An empty relative path reopens `base`. Links
    /// are followed, except a final one when `open_link` is set.
    pub fn open_key(
        &mut self,
        base: Option<KeyId>,
        path: &[u16],
        open_link: bool,
    ) -> Result<KeyId> {
        match self.walk(base, path, open_link)? {
            Walk::Found(i) => Ok(KeyId(i)),
            _ => Err(Error::NotFound),
        }
    }

    /// As `open_key` but without reading anything new from a hive: `None` if
    /// that is needed.
    pub fn find_key(
        &self,
        base: Option<KeyId>,
        path: &[u16],
        open_link: bool,
    ) -> Result<Option<KeyId>> {
        match self.look(base, path, open_link)? {
            Walk::Found(i) => Ok(Some(KeyId(i))),
            Walk::Load { .. } => Ok(None),
            Walk::Missing { .. } => Err(Error::NotFound),
        }
    }

    /// The key that `path` names, and true, or the one that it would be made in, and false.
    pub fn place(&mut self, base: Option<KeyId>, path: &[u16], open_link: bool) -> Result<(KeyId, bool)> {
        Ok(match self.walk(base, path, open_link)? {
            Walk::Found(i) => (KeyId(i), true),
            Walk::Missing { parent, .. } => (KeyId(parent), false),
            Walk::Load { .. } => return Err(Error::Corrupt),
        })
    }

    /// Opens or creates the last component of `path`; earlier components must
    /// exist.
    pub fn create_key(
        &mut self,
        base: Option<KeyId>,
        path: &[u16],
        options: &CreateOptions<'_>,
    ) -> Result<(KeyId, Disposition)> {
        let (parent, name) = match self.walk(base, path, options.link || options.open_link)? {
            Walk::Found(_) if options.link => return Err(Error::AlreadyExists),
            Walk::Found(i) => return Ok((KeyId(i), Disposition::OpenedExisting)),
            Walk::Missing { parent, name } => (parent, name),
            Walk::Load { .. } => return Err(Error::Corrupt),
        };
        let p = self.key(parent);
        if p.link {
            return Err(Error::AccessDenied);
        }
        if p.volatile && !options.volatile {
            return Err(Error::ChildMustBeVolatile);
        }
        let mut key = Key::new(parent, p.hive, p.depth + 1, name, options.volatile);
        key.link = options.link;
        key.last_write = filetime_now();
        key.class = options.class.unwrap_or_default().to_vec();
        key.security = Some(match options.security {
            Some(s) => s.to_vec(),
            None => self.read_security(p)?.to_vec(),
        });
        let i = self.push_key(key)?;
        self.attach(parent, i)?;
        self.child_list_modified(parent, options.volatile);
        Ok((KeyId(i), Disposition::Created))
    }

    /// Inserts a key into its parent's sorted child list.
    pub(crate) fn attach(&mut self, parent: u32, child: u32) -> Result<()> {
        match self.find_child(self.key(parent), &self.key(child).name) {
            Ok(_) => Err(Error::AlreadyExists),
            Err(at) => {
                self.key_mut(parent).children.insert(at, Child::Key(child));
                Ok(())
            }
        }
    }

    fn detach(&mut self, child: u32) {
        let parent = self.key(child).parent;
        if parent != NO_KEY {
            self.key_mut(parent)
                .children
                .retain(|&c| c != Child::Key(child));
        }
    }

    fn retire(&mut self, i: u32) {
        let k = self.key_mut(i);
        k.deleted = true;
        k.name = Vec::new();
        k.class = Vec::new();
        k.security = None;
        k.children = Vec::new();
        for v in std::mem::take(&mut k.values) {
            self.free_value(v);
        }
    }

    fn is_hive_root(&self, i: u32) -> bool {
        self.mounts[self.key(i).hive as usize]
            .as_ref()
            .is_some_and(|m| m.root == i)
    }

    /// Deletes a key without subkeys. Its id stays allocated and reports
    /// `KeyDeleted` from now on.
    pub fn delete_key(&mut self, key: KeyId) -> Result<()> {
        let k = match self.live(key) {
            // It is gone already.
            Err(Error::HiveUnloaded) => return Ok(()),
            k => k?,
        };
        if !k.children.is_empty() || self.is_hive_root(key.0) {
            return Err(Error::CannotDelete);
        }
        let (parent, volatile) = (k.parent, k.volatile);
        self.detach(key.0);
        self.child_list_modified(parent, volatile);
        self.retire(key.0);
        Ok(())
    }

    pub fn rename_key(&mut self, key: KeyId, new_name: &[u16]) -> Result<()> {
        let k = self.live(key)?;
        if new_name.is_empty() || new_name.contains(&(b'\\' as u16)) {
            return Err(Error::InvalidName);
        }
        if new_name.len() > MAX_KEY_NAME {
            return Err(Error::NameTooLong);
        }
        if self.is_hive_root(key.0) {
            return Err(Error::AccessDenied);
        }
        let (parent, volatile) = (k.parent, k.volatile);
        if let Ok(at) = self.find_child(self.key(parent), new_name) {
            if self.key(parent).children[at] != Child::Key(key.0) {
                return Err(Error::AlreadyExists);
            }
        }
        self.detach(key.0);
        let k = self.key_mut(key.0);
        k.name = new_name.to_vec();
        k.last_write = filetime_now();
        if !volatile {
            k.dirty |= DIRTY_META;
        }
        self.attach(parent, key.0)?;
        self.child_list_modified(parent, volatile);
        Ok(())
    }

    // ---- key queries --------------------------------------------------

    /// Full path, `\REGISTRY\...`, with links resolved.
    pub fn key_path(&self, key: KeyId) -> Result<Vec<u16>> {
        self.live(key)?;
        let mut chain = Vec::new();
        let mut at = key.0;
        while at != NO_KEY {
            chain.push(at);
            at = self.key(at).parent;
        }
        let mut path = Vec::new();
        for &i in chain.iter().rev() {
            path.push(b'\\' as u16);
            path.extend_from_slice(&self.key(i).name);
        }
        Ok(path)
    }

    pub fn parent(&self, key: KeyId) -> Result<Option<KeyId>> {
        let p = self.live(key)?.parent;
        Ok((p != NO_KEY).then_some(KeyId(p)))
    }

    /// Mount point of the hive containing `key`.
    pub fn hive_root(&self, key: KeyId) -> Result<KeyId> {
        let hive = self.live(key)?.hive;
        self.mounts[hive as usize]
            .as_ref()
            .map(|m| KeyId(m.root))
            .ok_or(Error::KeyDeleted)
    }

    pub fn key_info(&self, key: KeyId) -> Result<KeyInfo> {
        let k = self.live(key)?;
        let mut info = self.info_of(k)?;
        info.hive_root = self.is_hive_root(key.0);
        Ok(info)
    }

    /// Like [`Registry::key_info`], but with 0 for the largest lengths, for which all subkeys and
    /// values have to be looked at.
    pub fn key_summary(&self, key: KeyId) -> Result<KeyInfo> {
        let mut info = Self::summary_of(self.live(key)?);
        info.hive_root = self.is_hive_root(key.0);
        Ok(info)
    }

    /// Fails for a key that was deleted.
    pub fn check(&self, key: KeyId) -> Result<()> {
        self.live(key).map(drop)
    }

    fn summary_of(k: &Key) -> KeyInfo {
        KeyInfo {
            name: k.name.clone(),
            class: k.class.clone(),
            last_write: k.last_write,
            subkeys: k.children.len() as u32,
            max_subkey_name_len: 0,
            max_subkey_class_len: 0,
            values: k.values.len() as u32,
            max_value_name_len: 0,
            max_value_data_len: 0,
            volatile: k.volatile,
            link: k.link,
            hive_root: false,
        }
    }

    fn info_of(&self, k: &Key) -> Result<KeyInfo> {
        let mut info = Self::summary_of(k);
        for &c in &k.children {
            let (name, class) = match c {
                Child::Key(i) => (self.key(i).name.len() * 2, self.key(i).class.len() * 2),
                Child::Cell(c) => {
                    let n = self.hive(k.hive)?.key(c)?;
                    (n.name.len() * 2, n.class_len as usize)
                }
            };
            info.max_subkey_name_len = info.max_subkey_name_len.max(name as u32);
            info.max_subkey_class_len = info.max_subkey_class_len.max(class as u32);
        }
        for &v in &k.values {
            let (name, data) = match v {
                ValueRef::Own(i) => {
                    let v = &self.values[i as usize];
                    (v.name.len() * 2, v.data.len() as u32)
                }
                ValueRef::Cell(c) => {
                    let v = self.hive(k.hive)?.value(c)?;
                    (v.name.len() * 2, v.data_len)
                }
            };
            info.max_value_name_len = info.max_value_name_len.max(name as u32);
            info.max_value_data_len = info.max_value_data_len.max(data);
        }
        Ok(info)
    }

    /// Subkey at `index` in case-insensitive name order.
    pub fn enum_subkey(&self, key: KeyId, index: u32) -> Result<SubkeyInfo> {
        let k = self.live(key)?;
        match *k.children.get(index as usize).ok_or(Error::NoMoreEntries)? {
            Child::Key(i) => {
                let c = self.key(i);
                Ok(SubkeyInfo {
                    name: c.name.clone(),
                    class: c.class.clone(),
                    last_write: c.last_write,
                })
            }
            Child::Cell(c) => {
                let hive = self.hive(k.hive)?;
                let n = hive.key(c)?;
                Ok(SubkeyInfo {
                    name: n.name.to_vec(),
                    class: hive.class(&n)?,
                    last_write: n.last_write,
                })
            }
        }
    }

    /// Like [`Registry::enum_subkey`] with the subkey's own counts and maxima.
    pub fn enum_subkey_info(&self, key: KeyId, index: u32) -> Result<KeyInfo> {
        let k = self.live(key)?;
        match *k.children.get(index as usize).ok_or(Error::NoMoreEntries)? {
            Child::Key(i) => self.key_info(KeyId(i)),
            Child::Cell(c) => self.info_of(&self.load_key(k.hive, c, key.0, k.depth + 1)?),
        }
    }

    pub fn set_last_write(&mut self, key: KeyId, filetime: u64) -> Result<()> {
        self.live(key)?;
        self.modified(key.0, DIRTY_META, notify::ATTRIBUTES);
        self.key_mut(key.0).last_write = filetime;
        Ok(())
    }

    /// Self-relative security descriptor; empty when none was ever set.
    pub fn security(&self, key: KeyId) -> Result<&[u8]> {
        self.read_security(self.live(key)?)
    }

    pub fn set_security(&mut self, key: KeyId, descriptor: &[u8]) -> Result<()> {
        self.live(key)?;
        self.key_mut(key.0).security = Some(descriptor.to_vec());
        self.modified(key.0, DIRTY_META, notify::SECURITY);
        Ok(())
    }

    // ---- values -------------------------------------------------------

    /// Value at `index` in creation order.
    pub fn enum_value(&self, key: KeyId, index: u32) -> Result<Value<'_>> {
        let k = self.live(key)?;
        let v = *k.values.get(index as usize).ok_or(Error::NoMoreEntries)?;
        self.read_value(k.hive, v)
    }

    /// The default value has the empty name.
    pub fn value(&self, key: KeyId, name: &[u16]) -> Result<Value<'_>> {
        let k = self.live(key)?;
        let at = self.find_value(k, name).ok_or(Error::NotFound)?;
        self.read_value(k.hive, k.values[at])
    }

    pub fn set_value(&mut self, key: KeyId, name: &[u16], ty: u32, data: &[u8]) -> Result<()> {
        let k = self.live(key)?;
        if name.len() > MAX_VALUE_NAME {
            return Err(Error::NameTooLong);
        }
        if data.len() > i32::MAX as usize {
            return Err(Error::InvalidParameter);
        }
        let is_link_value = Name::Units(name).eq_ci(&Name::Units(&utf16(LINK_VALUE)));
        if k.link && !(ty == REG_LINK && is_link_value) {
            return Err(Error::AccessDenied);
        }
        let mut new = OwnValue {
            name: name.to_vec(),
            ty,
            data: data.to_vec(),
        };
        match self.find_value(k, name) {
            Some(at) => {
                let old = k.values[at];
                // Overwriting keeps the spelling the value was created with.
                new.name = self.value_name(k.hive, old)?.to_vec();
                self.free_value(old);
                let new = self.alloc_value(new)?;
                self.key_mut(key.0).values[at] = new;
            }
            None => {
                let new = self.alloc_value(new)?;
                self.key_mut(key.0).values.push(new);
            }
        }
        self.modified(key.0, DIRTY_VALUES, notify::LAST_SET);
        Ok(())
    }

    pub fn delete_value(&mut self, key: KeyId, name: &[u16]) -> Result<()> {
        let at = self
            .find_value(self.live(key)?, name)
            .ok_or(Error::NotFound)?;
        let old = self.key_mut(key.0).values.remove(at);
        self.free_value(old);
        self.modified(key.0, DIRTY_VALUES, notify::LAST_SET);
        Ok(())
    }

    /// Target of a link key opened with `open_link`.
    pub fn link_target(&self, key: KeyId) -> Result<Vec<u16>> {
        if !self.live(key)?.link {
            return Err(Error::InvalidParameter);
        }
        self.link_target_of(key.0)
    }

    /// Sets the absolute target path of a link key.
    pub fn set_link_target(&mut self, key: KeyId, target: &[u16]) -> Result<()> {
        if !self.live(key)?.link {
            return Err(Error::InvalidParameter);
        }
        let data: Vec<u8> = target.iter().flat_map(|c| c.to_le_bytes()).collect();
        self.set_value(key, &utf16(LINK_VALUE), REG_LINK, &data)
    }

    // ---- hives --------------------------------------------------------

    /// Mounts a hive as the last component of the absolute `path`, whose
    /// parent must exist, and applies `overlay` (from [`Registry::save_overlay`])
    /// to it. Without a `hive` the mount starts empty, or as the tree that
    /// [`Registry::save_tree`] wrote to `overlay`.
    ///
    /// Mounting at `\REGISTRY\MACHINE\SYSTEM` adds a volatile
    /// `CurrentControlSet` link when the hive lacks one.
    pub fn load_hive(
        &mut self,
        path: &[u16],
        hive: Option<Hive>,
        overlay: Option<&[u8]>,
    ) -> Result<KeyId> {
        let (parent, name) = match self.walk(None, path, true)? {
            Walk::Found(_) => return Err(Error::AlreadyExists),
            Walk::Missing { parent, name } => (parent, name),
            Walk::Load { .. } => return Err(Error::Corrupt),
        };
        if self.key(parent).link {
            return Err(Error::AccessDenied);
        }
        let hive_id = match self.mounts.iter().position(Option::is_none) {
            Some(free) => free,
            None => {
                self.mounts.push(None);
                self.mounts.len() - 1
            }
        };
        let first_new_key = self.keys.len();
        let base_root = hive.as_ref().map(Hive::root);
        self.mounts[hive_id] = Some(Mount {
            base: hive,
            root: first_new_key as u32,
            changes: 0,
        });

        let loaded = self.load_mount(hive_id as u32, base_root, parent, name, overlay);
        match loaded {
            Ok(root) => {
                self.attach(parent, root)?;
                self.synthesize_control_set(root)?;
                self.changed(parent, notify::NAME, false);
                Ok(KeyId(root))
            }
            Err(e) => {
                for key in self.keys.split_off(first_new_key) {
                    key.values.into_iter().for_each(|v| self.free_value(v));
                }
                self.mounts[hive_id] = None;
                Err(e)
            }
        }
    }

    fn load_mount(
        &mut self,
        hive_id: u32,
        base_root: Option<CellOffset>,
        parent: u32,
        name: Vec<u16>,
        overlay: Option<&[u8]>,
    ) -> Result<u32> {
        let depth = self.key(parent).depth + 1;
        let mut root = match base_root {
            Some(cell) => self.load_key(hive_id, cell, parent, depth)?,
            None => Key::new(parent, hive_id, depth, Vec::new(), false),
        };
        root.name = name;
        root.link = false;
        if base_root.is_none() {
            root.last_write = filetime_now();
        }
        let root = self.push_key(root)?;
        if let Some(bytes) = overlay {
            self.apply_overlay(root, bytes)?;
            self.key_mut(root).link = false;
        }
        Ok(root)
    }

    fn synthesize_control_set(&mut self, root: u32) -> Result<()> {
        let path = self.key_path(KeyId(root))?;
        if !Name::Units(&path).eq_ci(&Name::Units(&utf16(r"\REGISTRY\MACHINE\SYSTEM"))) {
            return Ok(());
        }
        let root = KeyId(root);
        let Ok(select) = self.open_key(Some(root), &utf16("Select"), false) else {
            return Ok(());
        };
        let current = match self.value(select, &utf16("Current")) {
            Ok(Value {
                ty: REG_DWORD,
                data,
                ..
            }) if data.len() == 4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
            _ => return Ok(()),
        };
        let set = utf16(&format!("ControlSet{current:03}"));
        let options = CreateOptions {
            volatile: true,
            link: true,
            ..Default::default()
        };
        if self.find_child(self.key(root.0), &set).is_err() {
            return Ok(());
        }
        let last_write = self.key(root.0).last_write;
        match self.create_key(Some(root), &utf16("CurrentControlSet"), &options) {
            Ok((link, _)) => {
                // Mounting alone must not make the hive root look modified.
                self.key_mut(root.0).last_write = last_write;
                let target = [path, vec![b'\\' as u16], set].concat();
                self.set_link_target(link, &target)
            }
            Err(Error::AlreadyExists) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Whether two ids are of the same mounted hive, be they deleted or not.
    pub fn same_hive(&self, a: KeyId, b: KeyId) -> bool {
        let hive = |k: KeyId| self.keys.get(k.0 as usize).filter(|k| !k.unloaded).map(|k| k.hive);
        hive(a).is_some() && hive(a) == hive(b)
    }

    /// Unmounts the hive rooted at `key`, discarding unsaved changes. All ids
    /// into the hive then fail with [`Error::HiveUnloaded`].
    pub fn unload_hive(&mut self, key: KeyId) -> Result<()> {
        let k = self.live(key)?;
        let (hive, parent) = (k.hive, k.parent);
        if hive == 0 || !self.is_hive_root(key.0) {
            return Err(Error::InvalidParameter);
        }
        let nested = self.keys.iter().any(|k| {
            !k.deleted
                && k.hive != hive
                && k.parent != NO_KEY
                && self.key(k.parent).hive == hive
                && !self.key(k.parent).deleted
        });
        if nested {
            return Err(Error::HiveBusy);
        }
        self.detach(key.0);
        for i in key.0..self.keys.len() as u32 {
            if self.key(i).hive == hive && !self.key(i).unloaded {
                if !self.key(i).deleted {
                    self.retire(i);
                }
                self.key_mut(i).unloaded = true;
            }
        }
        self.mounts[hive as usize] = None;
        self.changed(parent, notify::NAME, false);
        Ok(())
    }
}
