//! Programs that want to know what changes in a directory.
//!
//! Only guests change the files of drive C:, and they do it through this kernel, so it says
//! itself what happened; the host is not asked to watch anything.
use super::{
    Blob, Cx, Handler,
    io::{self, Device, Request},
};
use crate::{
    fs::Host,
    kernel::kernel,
    lock::Mutex,
    ob::{File, Object, Tables},
    status::*,
    vm,
};
use std::{
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::{AtomicU32, Ordering::*},
    },
};

const FILE_NAME: u32 = 1;
const DIR_NAME: u32 = 2;
/// Attributes, size, times and security, which are not told apart.
const CONTENT: u32 = 0x1FC;

pub const ADDED: u32 = 1;
pub const REMOVED: u32 = 2;
pub const MODIFIED: u32 = 3;
pub const OLD_NAME: u32 = 4;
pub const NEW_NAME: u32 = 5;

/// Changes that nobody has asked for yet are kept up to this number.
const KEPT: usize = 512;

/// What one directory handle watches. The first call fixes what it is about.
pub struct Watcher {
    dir: Host,
    tree: bool,
    filter: u32,
    extended: bool,
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    changes: Vec<(u32, PathBuf)>,
    /// There were more changes than could be kept or returned.
    lost: bool,
    waiting: Vec<Arc<Request>>,
}

#[derive(Default)]
pub struct Watchers {
    count: AtomicU32,
    all: Mutex<Vec<Weak<Watcher>>>,
}

impl Device for Watcher {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut s = self.state.lock();
        let Some(i) = s.waiting.iter().position(|x| Arc::ptr_eq(x, r)) else { return vec![] };
        s.waiting.remove(i);
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

impl Watcher {
    /// The changes so far as the caller wants them, or PENDING.
    fn take(&self, s: &mut State, room: usize) -> Result<(Status, Vec<u8>)> {
        if s.changes.is_empty() && !s.lost {
            return Err(PENDING);
        }
        let changes = std::mem::take(&mut s.changes);
        let mut out: Vec<u8> = vec![];
        let mut last = 0;
        for (action, name) in &changes {
            let text = name.to_string_lossy().replace('/', "\\");
            out.resize(out.len().next_multiple_of(if self.extended { 8 } else { 4 }), 0);
            let at = out.len();
            if at != 0 {
                out[last..last + 4].copy_from_slice(&((at - last) as u32).to_le_bytes());
            }
            last = at;
            let mut b = Blob::default().d(0).d(*action);
            if self.extended {
                let m = name.to_str().and_then(|n| self.dir.join(n).metadata().ok());
                let t = m.as_ref().map_or(0, |m| m.modified().map_or(0, crate::fs::nt_time));
                let (size, id) = m.as_ref().map_or((0, 0), |m| (m.len(), m.ino()));
                let kind = if m.is_some_and(|m| m.is_dir()) { 0x10 } else { 0x20 };
                b = b.q(t).q(t).q(t).q(t).q(size.next_multiple_of(4096)).q(size).d(kind).d(0).q(id).q(0);
            }
            out.extend(b.d(2 * text.encode_utf16().count() as u32).wide(&text).0);
        }
        if std::mem::take(&mut s.lost) || out.len() > room {
            return Ok((NOTIFY_ENUM_DIR, vec![]));
        }
        Ok((SUCCESS, out))
    }

    fn tell(&self, action: u32, kind: u32, path: &Host, done: &mut Vec<Arc<Request>>) {
        let Some(name) = path.below(&self.dir) else { return };
        let depth = name.components().count();
        if self.filter & kind == 0 || depth == 0 || depth > 1 && !self.tree {
            return;
        }
        let mut s = self.state.lock();
        if action == MODIFIED && s.changes.last().is_some_and(|c| c.0 == action && c.1 == name) {
            return;
        }
        if s.changes.len() < KEPT { s.changes.push((action, name.into())) } else { s.lost = true }
        if !s.waiting.is_empty() {
            let r = s.waiting.remove(0);
            if let Ok((status, data)) = self.take(&mut s, r.len) {
                r.settle(status, data.len() as u64, &data);
            }
            done.push(r);
        }
    }
}

/// Tells of a change to the file or directory at `path`. The requests it ends are returned,
/// to be given to `finish`.
pub fn changed(action: u32, dir: bool, path: &Host) -> Vec<Arc<Request>> {
    let mut done = vec![];
    let w = &kernel().watchers;
    if w.count.load(Relaxed) != 0 {
        let kind = match action {
            MODIFIED => CONTENT,
            _ if dir => DIR_NAME,
            _ => FILE_NAME,
        };
        let all: Vec<_> = w.all.lock().iter().filter_map(Weak::upgrade).collect();
        all.iter().for_each(|w| w.tell(action, kind, path, &mut done));
    }
    done
}
pub fn report(action: u32, dir: bool, path: &Host) {
    io::finish(changed(action, dir, path));
}

/// Called with the last handle of a directory.
pub fn closed(t: &mut Tables, f: &File) {
    let Some(w) = f.watcher.lock().take() else { return };
    let all = &kernel().watchers;
    all.all.lock().retain(|x| !std::ptr::eq(x.as_ptr(), &*w));
    all.count.fetch_sub(1, Relaxed);
    let waiting = std::mem::take(&mut w.state.lock().waiting);
    for r in waiting {
        r.settle(NOTIFY_CLEANUP, 0, &[]);
        io::finish_in(t, &r);
    }
}

fn notify(cx: &mut Cx, extended: bool) -> Result<Status> {
    let (buf, len) = (cx.a(5), cx.d(6) as usize);
    let (filter, tree) = (cx.d(7), cx.d(8) & 0xFF != 0);
    let c = io::begin(cx)?;
    let Object::File(f) = c.object.clone() else { return Err(INVALID_PARAMETER) };
    super::file::needs(c.access, super::rights::file::READ_DATA)?;
    if !f.dir {
        return Err(INVALID_PARAMETER);
    }
    note!("watch {} tree {tree} filter {filter:#x}", f.path);
    let w = f
        .watcher
        .lock()
        .get_or_insert_with(|| {
            let state = Mutex::default();
            let w = Arc::new(Watcher { dir: f.host.clone(), tree, filter, extended, state });
            kernel().watchers.all.lock().push(Arc::downgrade(&w));
            kernel().watchers.count.fetch_add(1, Relaxed);
            w
        })
        .clone();
    c.run(cx, w.clone(), (buf, len), (None, false), |r| {
        let mut s = w.state.lock();
        match w.take(&mut s, len) {
            Ok((status, data)) => {
                unsafe { vm::store(buf, &data) };
                Ok((status, data.len() as u64))
            }
            Err(e) => {
                s.waiting.extend(r.cloned());
                Err(e)
            }
        }
    })
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtNotifyChangeDirectoryFile", |cx| notify(cx, false)),
    ("NtNotifyChangeDirectoryFileEx", |cx| match cx.d(9) {
        1 => notify(cx, false),
        2 => notify(cx, true),
        c => {
            gap!("NtNotifyChangeDirectoryFileEx class {c}");
            Err(INVALID_INFO_CLASS)
        }
    }),
];
