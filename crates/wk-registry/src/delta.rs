//! Differencing hives, in which a layer of a container image has its changes to the hive of
//! the layer below.
use crate::{CreateOptions, Error, Hive, KeyId, Registry, Result, regf::CellOffset};

/// What a key in such a hive says about the one below.
const GONE: u8 = 1;
/// Nothing of it remains. 0 adds to it.
const REPLACES: u8 = 3;
/// The value below is gone.
const VALUE_GONE: u16 = 2;
const LINK: u16 = 0x10;
const DEPTH: usize = 512;

impl Registry {
    /// Applies a differencing hive to the hive whose root is `root`.
    pub fn apply_delta(&mut self, root: KeyId, delta: &Hive) -> Result<()> {
        self.apply_layer(root, delta, delta.root(), 0)
    }

    fn apply_layer(&mut self, to: KeyId, h: &Hive, from: CellOffset, depth: usize) -> Result<()> {
        if depth > DEPTH {
            return Err(Error::Corrupt);
        }
        let node = h.key(from)?;
        if let Ok(s) = h.security(&node) {
            self.set_security(to, s)?;
        }
        for v in h.values(&node)? {
            let v = h.value(v)?;
            let name = v.name.to_vec();
            if v.flags & VALUE_GONE != 0 {
                match self.delete_value(to, &name) {
                    Ok(()) | Err(Error::NotFound) => {}
                    Err(e) => return Err(e),
                }
            } else {
                self.set_value(to, &name, v.ty, &h.value_data(&v)?)?;
            }
        }
        for sub in h.subkeys(&node)? {
            let k = h.key(sub)?;
            let name = k.name.to_vec();
            if matches!(k.layer, GONE | REPLACES) {
                match self.open_key(Some(to), &name, true) {
                    Ok(old) => self.delete_tree(old)?,
                    Err(Error::NotFound) => {}
                    Err(e) => return Err(e),
                }
            }
            if k.layer == GONE {
                continue;
            }
            let class = h.class(&k)?;
            let o = CreateOptions { link: k.flags & LINK != 0, open_link: true, class: Some(&class), ..Default::default() };
            let (new, _) = self.create_key(Some(to), &name, &o)?;
            self.apply_layer(new, h, sub, depth + 1)?;
        }
        self.set_last_write(to, node.last_write)
    }

    fn delete_tree(&mut self, key: KeyId) -> Result<()> {
        while self.key_info(key)?.subkeys != 0 {
            let name = self.enum_subkey(key, 0)?.name;
            let sub = self.open_key(Some(key), &name, true)?;
            self.delete_tree(sub)?;
        }
        self.delete_key(key)
    }
}
