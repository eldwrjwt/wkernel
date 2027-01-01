//! Messages between drivers and servers: win32k asks csrss for its threads this way.

use super::exports;
use crate::nt::alpc::{self, Port};
use crate::status::*;
use crate::ob::{Object, tables};
use std::sync::Arc;

fn port(p: u64) -> Result<Arc<Port>> {
    let mut t = tables();
    match t.by_body(p).map(|i| t.object(i).clone()) {
        Some(Object::Port(p)) => Ok(p),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

exports! { TABLE:
    LpcRequestPort(to: u64, message: u64) -> Status {
        port(to).and_then(|p| alpc::notify(&p, message)).map_or_else(|e| e, |_| SUCCESS)
    }
    LpcSendWaitReceivePort(to: u64, flags: u32, send: u64, recv: u64, size: u64, timeout: u64) -> Status {
        if flags & !0x2_0000 != 0 || send == 0 {
            crate::gap!("LpcSendWaitReceivePort with flags {flags:#x}");
        }
        let until = crate::nt::deadline(timeout);
        port(to).and_then(|p| alpc::request(&p, send, recv, size, until)).map_or_else(|e| e, |_| SUCCESS)
    }
}
