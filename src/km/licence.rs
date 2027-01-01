//! SystemPolicyInformation (NtQuerySystemInformation class 0x86), answered through the licensing
//! call inside the loaded Windows kernel image, with policy values read from ProductPolicy.
#[cfg(target_arch = "x86_64")]
mod imp {
    use super::super::{Out as _, image};
    use crate::{arch, status::*, vm};
    use std::{collections::HashMap, sync::OnceLock};

    const LICENCE_TAG: [u8; 4] = *b"SLS ";
    const MAX_INPUT_LEN: u32 = 0x40_0000;
    const SPI_LEN: u32 = 0x20;
    const EXEC: u32 = 0x2000_0000;
    const WRITE: u32 = 0x8000_0000;

    static SPCALL: OnceLock<u64> = OnceLock::new();

    super::super::export! {
        query_license_value(
            name_ptr: u64,
            kind_out: *mut u32,
            data_out: *mut u8,
            data_len: u32,
            ret_len_out: *mut u32
        ) -> Status {
            if name_ptr == 0 || ret_len_out.is_null() {
                return INVALID_PARAMETER;
            }
            let name = crate::nt::ustr(name_ptr);
            note!("spcall licence {name}");
            let Some((kind, data)) = crate::nt::licence::lookup(&name) else {
                return OBJECT_NAME_NOT_FOUND;
            };
            unsafe {
                ret_len_out.put(data.len() as u32);
                if !kind_out.is_null() {
                    kind_out.put(kind);
                }
            }
            if (data_len as usize) < data.len() || (data_out.is_null() && !data.is_empty()) {
                return BUFFER_TOO_SMALL;
            }
            if !data.is_empty() {
                unsafe { vm::store(data_out as u64, &data) };
            }
            SUCCESS
        }
    }

    /// Reads a RIP-relative target RVA from a 7-byte instruction matching `opcode` at `at`.
    fn rip_target(code: &[u8], base_rva: usize, at: usize, opcode: [u8; 3]) -> Option<i64> {
        let insn = code.get(at..at + 7)?;
        if insn[..3] != opcode {
            return None;
        }
        let disp = i32::from_le_bytes(insn[3..7].try_into().ok()?);
        Some(base_rva as i64 + at as i64 + 7 + i64::from(disp))
    }

    /// Checks that `[rva, rva + size)` lies completely inside a writable non-executable section.
    fn is_writable_data(k: &image::Driver, rva: i64, size: u32) -> bool {
        let Ok(start) = u32::try_from(rva) else { return false };
        let Some(end) = start.checked_add(size) else { return false };
        k.pe.sections.iter().any(|s| {
            s.flags & WRITE != 0
                && s.flags & EXEC == 0
                && start >= s.rva
                && s.rva.checked_add(s.vsize).is_some_and(|se| end <= se)
        })
    }

    /// Finds the licensing dispatcher by summing pool-tag occurrences across chained unwind parts.
    fn find_spcall(k: &image::Driver) -> Option<u32> {
        let m = k.bytes();
        let pdata = k.pe.dirs.get(3).copied().unwrap_or_default();
        let mut counts: HashMap<u32, usize> = HashMap::new();
        for part in arch::functions(m, pdata) {
            let Some(code) = m.get(part.start as usize..part.end as usize) else { continue };
            let n = code.windows(LICENCE_TAG.len()).filter(|w| *w == LICENCE_TAG).count();
            if n > 0 {
                *counts.entry(part.function).or_default() += n;
            }
        }
        let (&rva, &count) = counts.iter().max_by_key(|(_, c)| *c)?;
        (count >= 8).then_some(rva)
    }

    /// Finds the table where the kernel keeps its licensing callbacks and SeExports pointer,
    /// cross-checking both writes and verifying the slots sit in writable data.
    fn find_slot_base(k: &image::Driver) -> Option<u64> {
        let m = k.bytes();
        let ex_upd_rva = i64::from(k.export_rva("ExUpdateLicenseData")?);
        let se_rva = i64::from(k.export_rva("SeExports")?);
        let lea_rax = [0x48, 0x8D, 0x05];
        let mov_load_rax = [0x48, 0x8B, 0x05];
        let mov_store_rax = [0x48, 0x89, 0x05];
        for s in k.pe.sections.iter().filter(|s| s.flags & EXEC != 0) {
            let start = s.rva as usize;
            let end = (start + s.vsize as usize).min(m.len());
            let Some(code) = m.get(start..end) else { continue };
            for i in 0..code.len().saturating_sub(6) {
                if rip_target(code, start, i, lea_rax) != Some(ex_upd_rva) {
                    continue;
                }
                let j_end = (i + 7 + 24).min(code.len().saturating_sub(6));
                for j in i + 7..j_end {
                    let Some(slot_rva) = rip_target(code, start, j, mov_store_rax) else { continue };
                    let k_end = (j + 7 + 80).min(code.len().saturating_sub(6));
                    let se_verified = (j + 7..k_end).any(|p| {
                        rip_target(code, start, p, mov_load_rax) == Some(se_rva) && {
                            let q_end = (p + 7 + 16).min(code.len().saturating_sub(6));
                            (p + 7..q_end).any(|q| rip_target(code, start, q, mov_store_rax) == Some(slot_rva + 0x18))
                        }
                    });
                    if se_verified && is_writable_data(k, slot_rva, 0x20) {
                        return Some(k.base + slot_rva as u64);
                    }
                }
            }
        }
        None
    }

    pub fn init() {
        let Some(k) = image::find("ntoskrnl.exe") else { return };
        let Some(spcall_rva) = find_spcall(k) else {
            gap!("SPCallServerHandleCall was not found in ntoskrnl.exe");
            return;
        };
        let Some(slot_base) = find_slot_base(k) else {
            gap!("licensing slot table was not found in ntoskrnl.exe");
            return;
        };
        unsafe {
            vm::write(slot_base + 0x08, image::callable(query_license_value as *const ()));
            if let Some(se_at) = image::export("ntoskrnl.exe", "SeExports") {
                let se_ptr = vm::read::<u64>(se_at);
                vm::write(slot_base + 0x18, se_ptr);
            }
        }
        let spcall = k.base + u64::from(spcall_rva);
        let _ = SPCALL.set(spcall);
        note!("spcall at {spcall:#x}, slots at {slot_base:#x}");
    }

    pub fn policy(buf: u64, len: u32, ret: u64) -> Result<Status> {
        let Some(&spcall) = SPCALL.get() else { return Err(NOT_SUPPORTED) };
        if len != SPI_LEN {
            return Err(INFO_LENGTH_MISMATCH);
        }
        if buf == 0 {
            return Err(BUFFER_TOO_SMALL);
        }
        if buf.checked_add(u64::from(SPI_LEN)).is_none_or(|e| e > vm::GUEST_END) {
            return Err(ACCESS_VIOLATION);
        }
        let (in_ptr, out_ptr, in_len, out_cap_in) = unsafe {
            (
                vm::read::<u64>(buf),
                vm::read::<u64>(buf + 0x08),
                vm::read::<u32>(buf + 0x10),
                vm::read::<u32>(buf + 0x14),
            )
        };
        if in_ptr == 0 || in_len == 0 {
            return Err(BUFFER_TOO_SMALL);
        }
        if in_len > MAX_INPUT_LEN {
            return Err(INVALID_PARAMETER);
        }
        if in_ptr.checked_add(u64::from(in_len)).is_none_or(|e| e > vm::GUEST_END) {
            return Err(ACCESS_VIOLATION);
        }
        if out_ptr != 0 && out_ptr.checked_add(u64::from(out_cap_in)).is_none_or(|e| e > vm::GUEST_END) {
            return Err(ACCESS_VIOLATION);
        }
        let input = unsafe { vm::slice(in_ptr, in_len as usize).to_vec() };
        let out_cap = if out_ptr != 0 { out_cap_in } else { 0 };
        let (mut out_buf, mut out_len) = (0u64, 0u32);
        let status = super::super::outside(|| unsafe {
            arch::call(
                spcall,
                [
                    input.as_ptr() as u64,
                    u64::from(in_len),
                    u64::from(out_cap),
                    &raw mut out_buf as u64,
                    &raw mut out_len as u64,
                ],
            )
        }) as Status;
        let output = if (status as i32) >= 0 && out_ptr != 0 && out_cap_in >= out_len && out_len > 0 {
            if out_buf == 0 {
                return Err(UNSUCCESSFUL);
            }
            Some(unsafe { vm::slice(out_buf, out_len as usize).to_vec() })
        } else {
            None
        };
        if out_buf != 0 {
            super::super::ex::free(out_buf);
        }
        if (status as i32) < 0 {
            return Err(status);
        }
        if out_ptr != 0 && out_cap_in < out_len {
            return Err(BUFFER_TOO_SMALL);
        }
        if let Some(bytes) = output {
            unsafe { vm::store(out_ptr, &bytes) };
        }
        unsafe {
            vm::write(buf + 0x14, out_len);
            if ret != 0 {
                vm::write(ret, SPI_LEN);
            }
        }
        Ok(SUCCESS)
    }
}

#[cfg(target_arch = "x86_64")]
pub use imp::{init, policy};

#[cfg(not(target_arch = "x86_64"))]
pub fn init() {}

#[cfg(not(target_arch = "x86_64"))]
pub fn policy(_buf: u64, _len: u32, _ret: u64) -> crate::status::Result<crate::status::Status> {
    Err(crate::status::NOT_SUPPORTED)
}
