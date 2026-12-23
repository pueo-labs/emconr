use std::io;

use libc::{c_void, iovec, pid_t, process_vm_readv, process_vm_writev};

/// Maximum single remote read/write size to bound supervisor memory use.
pub const MAX_REMOTE_READ: usize = 65_536;
pub const MAX_REMOTE_WRITE: usize = 65_536;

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

/// Writes `data` to `remote_addr` in process `pid` using `process_vm_writev`.
pub fn write_remote_mem(pid: u32, remote_addr: u64, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    if data.len() > MAX_REMOTE_WRITE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "remote write length {} exceeds cap {MAX_REMOTE_WRITE}",
                data.len()
            ),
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
    if addr_usize.checked_add(data.len()).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote address range overflow",
        ));
    }

    let local = iovec {
        iov_base: data.as_ptr().cast::<c_void>().cast_mut(),
        iov_len: data.len(),
    };
    let remote = iovec {
        iov_base: addr_usize as *mut c_void,
        iov_len: data.len(),
    };
    // SAFETY: local references a readable buffer of data.len() bytes (process_vm_writev
    // only reads from local_iov); remote is validated by the kernel in the target process.
    let n = unsafe { process_vm_writev(pid as pid_t, &local, 1, &remote, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}
