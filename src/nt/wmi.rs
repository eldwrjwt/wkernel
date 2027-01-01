//! The device through which programs reach the blocks of data and the events of WMI that drivers
//! have, each under a GUID. No driver here has any: there are no network adapters, whose events
//! are what services ask for. So a block cannot be opened to be read. Waiting for events is allowed
//! for every GUID, as a driver may come with it later.
use super::{Attributes, Cx, put};
use crate::{
    ob::{self, Object},
    status::*,
    vm::read,
};

const KIND: &str = "WmiGuid";
const OPEN: u32 = 0x22_413C;
const OPEN_FOR_EVENTS: u32 = 0x22_4140;
/// Waits for an event of any of the blocks whose handles are in the input.
const NEXT_EVENTS: u32 = 0x22_8144;

/// Whether the name of a block, which has no directory in the namespace, is a proper one.
fn is_block(name: &str) -> bool {
    const AT: &str = r"\WmiGuid\";
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    let Some(guid) = name.strip_prefix(AT) else { return false };
    guid.len() == 36
        && guid.bytes().enumerate().all(|(i, c)| if DASHES.contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() })
}

pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input, given, out, room) = (cx.d(5), cx.a(6), cx.d(7), cx.a(8), cx.d(9));
    match code {
        // Attributes, access and room for the handle.
        OPEN | OPEN_FOR_EVENTS if given >= 0x18 && room >= 0x18 => {
            let (attributes, access): (u64, u32) = unsafe { (read(input), read(input + 8)) };
            let name = Attributes::read(attributes).name;
            note!("WMI block {name}");
            if !is_block(&name) {
                return Err(INVALID_PARAMETER);
            }
            if code == OPEN {
                return Err(WMI_GUID_NOT_FOUND);
            }
            put(out + 0x10, ob::create(Object::Opaque(KIND), None, access).0);
            Ok((SUCCESS, 0x18))
        }
        NEXT_EVENTS => Err(PENDING),
        OPEN | OPEN_FOR_EVENTS => Err(INVALID_PARAMETER),
        _ => {
            gap!("WMI request {code:#x}");
            Err(INVALID_DEVICE_REQUEST)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_block;

    #[test]
    fn names_of_blocks() {
        assert!(is_block(r"\WmiGuid\981F2D7D-B1F3-11D0-8DD7-00C04FC3358C"));
        assert!(!is_block(r"\WmiGuid\981F2D7D-B1F3-11D0-8DD7-00C04FC3358"));
        assert!(!is_block(r"\WmiGuid\981F2D7D+B1F3-11D0-8DD7-00C04FC3358C"));
        assert!(!is_block(r"\Device\981F2D7D-B1F3-11D0-8DD7-00C04FC3358C"));
    }
}
