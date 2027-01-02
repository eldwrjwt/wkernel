//! The rights that calls by handle ask for, by the kind of object.
//!
//! Each is what Windows 11 was seen to refuse the call without. Where one right is enough of several,
//! who has the stronger one always has the weaker one as well, see `security::spelled`.

pub const READ_CONTROL: u32 = 0x2_0000;
pub const WRITE_DAC: u32 = 0x4_0000;
pub const WRITE_OWNER: u32 = 0x8_0000;
pub const SYSTEM_SECURITY: u32 = 0x100_0000;
pub const DELETE: u32 = 0x1_0000;
pub const SYNCHRONIZE: u32 = 0x10_0000;
/// What can be seen without any.
pub const NONE: u32 = 0;

pub mod process {
    pub const TERMINATE: u32 = 1;
    pub const CREATE_THREAD: u32 = 2;
    pub const SET_SESSION: u32 = 4;
    pub const VM_OPERATION: u32 = 8;
    pub const VM_READ: u32 = 0x10;
    pub const VM_WRITE: u32 = 0x20;
    pub const DUP_HANDLE: u32 = 0x40;
    pub const CREATE_PROCESS: u32 = 0x80;
    pub const SET_QUOTA: u32 = 0x100;
    pub const SET_INFORMATION: u32 = 0x200;
    pub const QUERY_INFORMATION: u32 = 0x400;
    pub const SUSPEND_RESUME: u32 = 0x800;
    pub const QUERY_LIMITED: u32 = 0x1000;
    pub const SET_LIMITED: u32 = 0x2000;
}

pub mod thread {
    pub const TERMINATE: u32 = 1;
    pub const SUSPEND_RESUME: u32 = 2;
    pub const ALERT: u32 = 4;
    pub const GET_CONTEXT: u32 = 8;
    pub const SET_CONTEXT: u32 = 0x10;
    pub const SET_INFORMATION: u32 = 0x20;
    pub const QUERY_INFORMATION: u32 = 0x40;
    pub const SET_TOKEN: u32 = 0x80;
    pub const IMPERSONATE: u32 = 0x100;
    pub const DIRECT_IMPERSONATION: u32 = 0x200;
    pub const SET_LIMITED: u32 = 0x400;
    pub const QUERY_LIMITED: u32 = 0x800;
    pub const RESUME: u32 = 0x1000;
}

pub mod token {
    pub const ASSIGN_PRIMARY: u32 = 1;
    pub const DUPLICATE: u32 = 2;
    pub const IMPERSONATE: u32 = 4;
    pub const QUERY: u32 = 8;
    pub const QUERY_SOURCE: u32 = 0x10;
    pub const ADJUST_PRIVILEGES: u32 = 0x20;
    pub const ADJUST_GROUPS: u32 = 0x40;
    pub const ADJUST_DEFAULT: u32 = 0x80;
    pub const ADJUST_SESSION: u32 = 0x100;
}

/// Events, semaphores, timers, completion ports.
pub mod state {
    pub const QUERY: u32 = 1;
    pub const MODIFY: u32 = 2;
}

pub mod job {
    pub const ASSIGN_PROCESS: u32 = 1;
    pub const SET_ATTRIBUTES: u32 = 2;
    pub const QUERY: u32 = 4;
    pub const TERMINATE: u32 = 8;
}

pub mod section {
    pub const QUERY: u32 = 1;
    pub const MAP_WRITE: u32 = 2;
    pub const MAP_READ: u32 = 4;
    pub const MAP_EXECUTE: u32 = 8;

    /// For a view with this protection.
    pub fn to_map(protect: u32) -> u32 {
        match protect & 0xFF {
            0x04 => MAP_WRITE,
            0x10 => MAP_EXECUTE,
            0x20 => MAP_READ | MAP_EXECUTE,
            0x40 => MAP_WRITE | MAP_EXECUTE,
            // Writing into a copy only reads the section.
            0x80 => MAP_READ | MAP_EXECUTE,
            _ => MAP_READ,
        }
    }
}

pub mod key {
    pub const QUERY_VALUE: u32 = 1;
    pub const SET_VALUE: u32 = 2;
    pub const CREATE_SUB_KEY: u32 = 4;
    pub const ENUMERATE: u32 = 8;
    pub const NOTIFY: u32 = 0x10;
}

/// Files and what devices open as such. Of a directory the first three are to list it, and to make
/// files and directories in it.
pub mod file {
    pub const READ_DATA: u32 = 1;
    pub const WRITE_DATA: u32 = 2;
    pub const APPEND_DATA: u32 = 4;
    pub const EXECUTE: u32 = 0x20;
    pub const DELETE_CHILD: u32 = 0x40;
    pub const READ_ATTRIBUTES: u32 = 0x80;
    pub const WRITE_ATTRIBUTES: u32 = 0x100;
    /// To write anywhere, or only at the end.
    pub const WRITE: u32 = WRITE_DATA | APPEND_DATA;

    /// What a control code says itself.
    pub fn to_control(code: u32) -> [u32; 2] {
        [(code >> 14 & 1) * READ_DATA, (code >> 15 & 1) * WRITE_DATA]
    }
    /// For a section with this protection.
    pub fn to_section(protect: u32) -> u32 {
        match protect & 0xFF {
            0x04 => READ_DATA | WRITE_DATA,
            0x10 => EXECUTE,
            0x20 | 0x80 => READ_DATA | EXECUTE,
            0x40 => READ_DATA | WRITE_DATA | EXECUTE,
            _ => READ_DATA,
        }
    }
}

pub mod directory {
    pub const QUERY: u32 = 1;
    pub const TRAVERSE: u32 = 2;
    pub const CREATE_OBJECT: u32 = 4;
    pub const CREATE_SUBDIRECTORY: u32 = 8;
}

pub mod port {
    pub const CONNECT: u32 = 1;
}
