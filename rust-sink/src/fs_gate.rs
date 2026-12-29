use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

#[derive(Debug, PartialEq, Eq)]
pub enum FsGateError {
    PathTraversal,
    SymlinkRejected,
    NotRegularFile,
    NotFound,
    Io(i32),
}

/// Pinned file descriptor for the allowed workspace root directory.
/// Opened once with `O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW` so all
/// subsequent opens happen strictly relative to this descriptor.
pub struct RootDir {
    fd: OwnedFd,
}

impl RootDir {
    pub fn open(path: &Path) -> Result<Self, io::Error> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in root path"))?;
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Validates that `rel_path` is strictly relative (no leading `/`, no empty
/// segments, no `.` or `..`, no NUL).
pub fn validate_relative_path(rel_path: &str) -> Result<(), FsGateError> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.as_bytes().contains(&0) {
        return Err(FsGateError::PathTraversal);
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(FsGateError::PathTraversal);
        }
    }
    Ok(())
}

fn map_errno(errno: i32) -> FsGateError {
    match errno {
        libc::ELOOP | libc::EXDEV => FsGateError::SymlinkRejected,
        libc::ENOTDIR => FsGateError::SymlinkRejected,
        libc::ENOENT => FsGateError::NotFound,
        other => FsGateError::Io(other),
    }
}

fn verify_regular_file(file: File) -> Result<File, FsGateError> {
    let meta = file.metadata().map_err(|e| {
        FsGateError::Io(e.raw_os_error().unwrap_or(libc::EIO))
    })?;
    if !meta.is_file() {
        return Err(FsGateError::NotRegularFile);
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn try_openat2(root_fd: RawFd, rel_path: &str, flags: u64, mode: u64) -> Result<Option<File>, FsGateError> {
    let c_rel = CString::new(rel_path).map_err(|_| FsGateError::PathTraversal)?;
    let how = OpenHow {
        flags,
        mode,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    let res = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if res < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if errno == libc::ENOSYS {
            return Ok(None);
        }
        return Err(map_errno(errno));
    }
    let file = unsafe { File::from_raw_fd(res as RawFd) };
    verify_regular_file(file).map(Some)
}

/// Portable POSIX fallback: walks every path segment relative to `root_fd` using
/// `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` for intermediate dirs and
/// `openat(..., O_NOFOLLOW | O_CLOEXEC)` for the final file, then checks `fstat`.
pub fn open_via_openat_walk(
    root_fd: RawFd,
    rel_path: &str,
    for_write: bool,
) -> Result<File, FsGateError> {
    validate_relative_path(rel_path)?;
    let segments: Vec<&str> = rel_path.split('/').collect();
    let mut held_dir: Option<OwnedFd> = None;
    let mut cur_fd: RawFd = root_fd;

    for &dir_seg in &segments[..segments.len() - 1] {
        let c_seg = CString::new(dir_seg).map_err(|_| FsGateError::PathTraversal)?;
        let next = unsafe {
            libc::openat(
                cur_fd,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            return Err(map_errno(errno));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(next) };
        cur_fd = owned.as_raw_fd();
        held_dir = Some(owned);
    }

    let leaf = segments[segments.len() - 1];
    let c_leaf = CString::new(leaf).map_err(|_| FsGateError::PathTraversal)?;
    let raw = if for_write {
        unsafe {
            libc::openat(
                cur_fd,
                c_leaf.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        }
    } else {
        unsafe {
            libc::openat(
                cur_fd,
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        }
    };
    drop(held_dir);
    if raw < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        return Err(map_errno(errno));
    }
    let file = unsafe { File::from_raw_fd(raw) };
    verify_regular_file(file)
}

/// Opens a regular file strictly beneath `root` for reading, using Linux
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with portable `openat` walk
/// fallback on `ENOSYS`.
pub fn open_confined_read(root: &RootDir, rel_path: &str) -> Result<File, FsGateError> {
    open_confined_read_with_hook(root, rel_path, || {})
}

/// Same as `open_confined_read`, with a test hook invoked strictly *after*
/// syntactic path validation and *before* `openat2` to deterministically test
/// TOCTOU swaps of intermediate directories into symlinks.
pub fn open_confined_read_with_hook<F: FnOnce()>(
    root: &RootDir,
    rel_path: &str,
    before_open_hook: F,
) -> Result<File, FsGateError> {
    validate_relative_path(rel_path)?;
    before_open_hook();

    #[cfg(target_os = "linux")]
    {
        let flags = (libc::O_RDONLY | libc::O_CLOEXEC) as u64;
        if let Some(file) = try_openat2(root.as_raw_fd(), rel_path, flags, 0)? {
            return Ok(file);
        }
    }
    open_via_openat_walk(root.as_raw_fd(), rel_path, false)
}

/// Opens (or creates) a regular file strictly beneath `root` for writing, using
/// Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with `openat` fallback.
pub fn open_confined_write(root: &RootDir, rel_path: &str) -> Result<File, FsGateError> {
    validate_relative_path(rel_path)?;

    #[cfg(target_os = "linux")]
    {
        let flags = (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC) as u64;
        if let Some(file) = try_openat2(root.as_raw_fd(), rel_path, flags, 0o600)? {
            return Ok(file);
        }
    }
    open_via_openat_walk(root.as_raw_fd(), rel_path, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("jfp_openat2_{tag}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn real_fs_openat2_allows_regular_file_in_root() {
        let base = make_temp_dir("regular");
        let work = base.join("work");
        fs::create_dir_all(work.join("nested")).unwrap();

        let root = RootDir::open(&work).unwrap();
        {
            let mut f = open_confined_write(&root, "nested/hello.txt").unwrap();
            f.write_all(b"confined-ok").unwrap();
            f.sync_all().unwrap();
        }
        let mut f = open_confined_read(&root, "nested/hello.txt").unwrap();
        let mut buf = String::new();
        f.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "confined-ok");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn real_fs_openat2_rejects_leaf_symlink_outside_root() {
        let base = make_temp_dir("leaf_sym");
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        let secret = base.join("outside_secret.txt");
        fs::write(&secret, b"TOP_SECRET").unwrap();
        symlink(&secret, work.join("escape.txt")).unwrap();

        let root = RootDir::open(&work).unwrap();
        let err = open_confined_read(&root, "escape.txt").unwrap_err();
        assert_eq!(err, FsGateError::SymlinkRejected);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn real_fs_openat2_rejects_intermediate_dir_symlink_outside_root() {
        let base = make_temp_dir("dir_sym");
        let work = base.join("work");
        let outside = base.join("outside_dir");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"OUTSIDE_DIR_SECRET").unwrap();
        symlink(&outside, work.join("sub")).unwrap();

        let root = RootDir::open(&work).unwrap();
        let err = open_confined_read(&root, "sub/secret.txt").unwrap_err();
        assert_eq!(err, FsGateError::SymlinkRejected);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn real_fs_openat2_blocks_deterministic_toctou_intermediate_dir_swap() {
        let base = make_temp_dir("toctou");
        let work = base.join("work");
        let sub = work.join("sub");
        let outside = base.join("outside_dir");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sub.join("data.txt"), b"SAFE_DATA").unwrap();
        fs::write(outside.join("data.txt"), b"SECRET_AFTER_SWAP").unwrap();

        let root = RootDir::open(&work).unwrap();
        // Hook runs AFTER syntactic path validation and IMMEDIATELY BEFORE openat2():
        // replaces real directory `work/sub` with a symlink pointing to `outside_dir`.
        let err = open_confined_read_with_hook(&root, "sub/data.txt", || {
            fs::remove_dir_all(&sub).unwrap();
            symlink(&outside, &sub).unwrap();
        })
        .unwrap_err();
        assert_eq!(err, FsGateError::SymlinkRejected);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn real_fs_portable_openat_walk_rejects_leaf_and_intermediate_symlinks() {
        let base = make_temp_dir("walk_fallback");
        let work = base.join("work");
        let outside = base.join("outside");
        fs::create_dir_all(work.join("okdir")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(work.join("okdir/ok.txt"), b"walk-ok").unwrap();
        fs::write(outside.join("secret.txt"), b"SECRET").unwrap();
        symlink(outside.join("secret.txt"), work.join("leaf.txt")).unwrap();
        symlink(&outside, work.join("bad_dir")).unwrap();

        let root = RootDir::open(&work).unwrap();
        let mut f = open_via_openat_walk(root.as_raw_fd(), "okdir/ok.txt", false).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "walk-ok");

        assert_eq!(
            open_via_openat_walk(root.as_raw_fd(), "leaf.txt", false).unwrap_err(),
            FsGateError::SymlinkRejected
        );
        assert_eq!(
            open_via_openat_walk(root.as_raw_fd(), "bad_dir/secret.txt", false).unwrap_err(),
            FsGateError::SymlinkRejected
        );

        let _ = fs::remove_dir_all(&base);
    }
}
