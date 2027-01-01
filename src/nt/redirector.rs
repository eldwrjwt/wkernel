//! The network redirector, `\Device\LanmanRedirector`, as far as the workstation service
//! manages it: a redirector without transports and so without connections. Opening a file of
//! another machine fails in [`crate::fs::resolve`].
use super::{Blob, Cx};
use crate::{lock::Mutex, status::*, vm};

const START: u32 = 0x14_0191;
const STOP: u32 = 0x14_0194;
const SET_CONFIGURATION: u32 = 0x14_0199;
const CONFIGURATION: u32 = 0x14_019E;
const TRANSPORTS: u32 = 0x14_01A3;
const CONNECTIONS: u32 = 0x14_01A7;
const STATISTICS: u32 = 0x14_01D0;
const SET_DOMAIN: u32 = 0x14_01E0;

/// The fields of WKSTA_INFO_502, with their documented defaults where one is not zero.
type Configuration = [u32; 35];
static CONFIGURED: Mutex<Configuration> = Mutex::new({
    let mut c = [0; 35];
    // Waiting for a character device: how long in all, for how much, and for how many.
    (c[0], c[1], c[2]) = (3600, 250, 16);
    // Keeping idle connections, commands at once, and waiting for an answer.
    (c[3], c[4], c[5]) = (600, 50, 60);
    c
});
/// STAT_WORKSTATION_0: nothing was sent or received.
const STATISTICS_SIZE: usize = 0xD8;

/// A request starts with a type, a version and a level. An enumeration also finds its counts there.
const REQUEST: u32 = 0x24;
const ENTRIES: u64 = 0x18;

/// NtFsControlFile.
pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (input, given, out, room) = (cx.a(6), cx.d(7), cx.a(8), cx.d(9) as usize);
    let b = match cx.d(5) {
        START | CONFIGURATION => CONFIGURED.lock().iter().fold(Blob::default(), |b, v| b.d(*v)),
        SET_CONFIGURATION => {
            if room != size_of::<Configuration>() {
                return Err(INVALID_BUFFER_SIZE);
            }
            *CONFIGURED.lock() = unsafe { vm::read(out) };
            Blob::default()
        }
        TRANSPORTS | CONNECTIONS if given >= REQUEST => {
            // How many, and the room they would need.
            unsafe { vm::write(input + ENTRIES, [0u32; 2]) };
            Blob::default()
        }
        STATISTICS => Blob::default().zero(STATISTICS_SIZE),
        // Without connections nothing has to end, and nobody is to be told of a domain.
        STOP | SET_DOMAIN => Blob::default(),
        code => {
            gap!("redirector control {code:#x}, {given} bytes in, {room} out");
            return Err(INVALID_DEVICE_REQUEST);
        }
    };
    if b.0.len() > room {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(out, &b.0) };
    Ok((SUCCESS, b.0.len() as u64))
}
