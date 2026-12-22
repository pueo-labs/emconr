use std::io;

use libc::{c_void, iovec, pid_t, process_vm_readv};

/// Maximum single remote read size to bound supervisor memory use.
pub const MAX_REMOTE_READ: usize = 65_536;

/// Reads `len` bytes from `remote_addr` in process `pid` using `process_vm_readv`.
pub fn read_remote_mem(pid: u32, remote_addr: u64, len: usize) -> io::Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_REMOTE_READ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("remote read length {len} exceeds cap {MAX_REMOTE_READ}"),
        ));
    }
    if remote_addr == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "null remote address",
        ));
    }
    let addr_usize = usize::try_from(remote_addr)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "remote address overflow"))?;
    if addr_usize.checked_add(len).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote address range overflow",
        ));
    }

    let mut buf = vec![0u8; len];
    let local = iovec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: len,
    };
    let remote = iovec {
        iov_base: addr_usize as *mut c_void,
        iov_len: len,
    };
    // SAFETY: local points to a writable buffer of `len` bytes; remote points into
    // the paused target process's address space and is validated by the kernel.
    let n = unsafe { process_vm_readv(pid as pid_t, &local, 1, &remote, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if (n as usize) != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("short process_vm_readv: got {n} of {len} bytes"),
        ));
    }
    Ok(buf)
}

/// Reads a `Copy` POD struct of type `T` from `remote_addr` in process `pid`.
pub fn read_remote_struct<T: Copy>(pid: u32, remote_addr: u64) -> io::Result<T> {
    let bytes = read_remote_mem(pid, remote_addr, std::mem::size_of::<T>())?;
    // SAFETY: read_remote_mem returned exactly size_of::<T>() initialized bytes,
    // and we copy into an unaligned stack value using read_unaligned.
    Ok(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}
