//! `BPF_MAP_UPDATE_BATCH`, which aya does not wrap.
//!
//! One syscall writes many entries. The kernel applies them in order and
//! stops at the first that fails, reporting how many went in, so a
//! caller learns exactly which entries are written. On a kernel or map
//! type without batch updates the call fails before writing anything.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// `enum bpf_cmd`'s `BPF_MAP_UPDATE_BATCH`.
const BPF_MAP_UPDATE_BATCH: libc::c_long = 26;

/// `union bpf_attr`'s `batch` member.
#[repr(C)]
struct BatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

/// Write `keys[i] → values[i]` for every `i`, in order, with `BPF_ANY`.
/// `K` and `V` must be the map's exact key and value layouts.
///
/// `Err((n, e))`: the first `n` entries were written, and the next one,
/// or the call itself when `n` is 0, failed with `e`.
pub fn update<K: aya::Pod, V: aya::Pod>(
    fd: BorrowedFd<'_>,
    keys: &[K],
    values: &[V],
) -> Result<(), (usize, io::Error)> {
    assert_eq!(keys.len(), values.len(), "one value per key");
    if keys.is_empty() {
        return Ok(());
    }
    let count = u32::try_from(keys.len()).expect("a batch fits a u32");
    let mut attr = BatchAttr {
        in_batch: 0,
        out_batch: 0,
        keys: keys.as_ptr() as u64,
        values: values.as_ptr() as u64,
        count,
        map_fd: fd.as_raw_fd() as u32,
        elem_flags: 0,
        flags: 0,
    };
    // SAFETY: `attr` is a valid `bpf_attr.batch` for the call's length,
    // and `keys`/`values` outlive it; the kernel reads `count` entries of
    // the map's key and value size from each and writes back `count`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_BATCH,
            &mut attr as *mut BatchAttr,
            std::mem::size_of::<BatchAttr>(),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    // The kernel reports what it wrote before the failure. A call refused
    // before any element leaves `count` as it was, so cap it.
    let done = (attr.count as usize).min(keys.len());
    let done = if done == keys.len() { 0 } else { done };
    Err((done, e))
}

/// Whether `e`, failing a batch before its first entry, may mean the
/// kernel or map type has no batch updates rather than that the entry is
/// bad: `EINVAL` (a kernel that predates the command), `EOPNOTSUPP`, or
/// the kernel's internal `ENOTSUPP` (524) that the batch commands leak.
pub fn maybe_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(524)
    )
}
