use std::{
    ffi::OsString,
    io::{self, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::FromRawHandle,
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetSecurityInfo, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, GetFileInformationByHandle, GetVolumeInformationByHandleW, MoveFileExW, BY_HANDLE_FILE_INFORMATION, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    },
    System::{
        Com::CoTaskMemFree,
        Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath},
};

/// `FILE_PERSISTENT_ACLS` (winnt.h): the file system keeps ACLs.
const FILE_PERSISTENT_ACLS: u32 = 0x8;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

unsafe fn from_wide(p: *const u16) -> OsString {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    OsString::from_wide(std::slice::from_raw_parts(p, n))
}

fn denied(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, what)
}

pub fn user_sid() -> io::Result<String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        // u64 storage keeps the TOKEN_USER header aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
            return Err(io::Error::last_os_error());
        }
        let out = from_wide(s).into_string().map_err(|_| io::Error::other("SID is not text"));
        LocalFree(s.cast());
        out
    }
}

struct Sd {
    sd: PSECURITY_DESCRIPTOR,
    sid: String,
    dir: bool,
}

impl Sd {
    fn new(dir: bool) -> io::Result<Sd> {
        let sid = user_sid()?;
        let f = if dir { "OICI" } else { "" };
        let sddl = format!("O:{sid}D:P(A;{f};FA;;;{sid})(A;{f};FA;;;SY)");
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl.as_ref()).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sd { sd, sid, dir })
    }

    fn attrs(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.sd, bInheritHandle: 0 }
    }

    fn owner_and_dacl(&self) -> io::Result<(PSID, *mut ACL)> {
        unsafe {
            let (mut owner, mut d): (PSID, i32) = (std::ptr::null_mut(), 0);
            let (mut present, mut dacl): (i32, *mut ACL) = (0, std::ptr::null_mut());
            if GetSecurityDescriptorOwner(self.sd, &mut owner, &mut d) == 0
                || GetSecurityDescriptorDacl(self.sd, &mut present, &mut dacl, &mut d) == 0
                || present == 0
                || dacl.is_null()
                || owner.is_null()
            {
                return Err(io::Error::other("bad security descriptor"));
            }
            Ok((owner, dacl))
        }
    }

    fn read(h: HANDLE) -> io::Result<String> {
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            let rc = GetSecurityInfo(h, SE_FILE_OBJECT, info, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
            let mut s: *mut u16 = std::ptr::null_mut();
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, info, &mut s, std::ptr::null_mut());
            LocalFree(sd);
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let out = from_wide(s).to_string_lossy().into_owned();
            LocalFree(s.cast());
            Ok(out)
        }
    }

    fn verify(&self, h: HANDLE, path: &Path) -> io::Result<()> {
        keeps_acls(h, path)?;
        let got = Sd::read(h)?;
        if !sddl_matches(&got, &self.sid, self.dir) {
            return Err(denied(format!("{} could not be made private to this user (got {got})", path.display())));
        }
        Ok(())
    }
}

fn keeps_acls(h: HANDLE, path: &Path) -> io::Result<()> {
    let mut flags = 0u32;
    if unsafe { GetVolumeInformationByHandleW(h, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(denied(format!("{} is on a drive without access control (FAT32/exFAT?); uvsign keeps its files only on NTFS or ReFS", path.display())));
    }
    Ok(())
}

impl Drop for Sd {
    fn drop(&mut self) {
        unsafe { LocalFree(self.sd) };
    }
}

/// A SID as SDDL writes it, `S-1-…` or an alias (`LA`, `BA`, `SY`, …), in its
/// full `S-1-…` form. SDDL output uses the alias whenever one exists (the
/// built-in Administrator, RID 500, is `LA`), so SIDs are compared this way,
/// never as the text SDDL happened to print.
pub fn canonical_sid(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    unsafe {
        let mut psid: PSID = std::ptr::null_mut();
        if ConvertStringSidToSidW(wide(s.as_ref()).as_ptr(), &mut psid) == 0 {
            return None;
        }
        let mut out: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSidToStringSidW(psid, &mut out);
        LocalFree(psid);
        if ok == 0 {
            return None;
        }
        let r = from_wide(out).into_string().ok();
        LocalFree(out.cast());
        r
    }
}

/// Same SID, whichever way each is written. An unparsable one matches nothing.
pub fn same_sid(a: &str, b: &str) -> bool {
    matches!((canonical_sid(a), canonical_sid(b)), (Some(x), Some(y)) if x == y)
}

pub fn sddl_matches(sddl: &str, sid: &str, dir: bool) -> bool {
    let Some(rest) = sddl.strip_prefix("O:") else { return false };
    let Some(d) = rest.find("D:") else { return false };
    if !same_sid(&rest[..d], sid) {
        return false;
    }
    let dacl = &rest[d + 2..];
    let Some(open) = dacl.find('(') else { return false };
    if !dacl[..open].contains('P') || !dacl.ends_with(')') {
        return false;
    }
    let f = if dir { "OICI" } else { "" };
    let mut got = vec![];
    for ace in dacl[open + 1..dacl.len() - 1].split(")(") {
        let a: Vec<&str> = ace.split(';').collect();
        if a.len() != 6 || a[0] != "A" || a[1] != f || a[2] != "FA" || !a[3].is_empty() || !a[4].is_empty() {
            return false;
        }
        match canonical_sid(a[5]) {
            Some(t) => got.push(t),
            None => return false,
        }
    }
    let (Some(me), Some(system)) = (canonical_sid(sid), canonical_sid("SY")) else { return false };
    let mut want = vec![me, system];
    got.sort_unstable();
    want.sort_unstable();
    got == want
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// The user, Administrators (elevated runs), SYSTEM, TrustedInstaller (`C:\`).
fn trusted_owner(owner: &str, sid: &str) -> bool {
    ["BA", "SY", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", sid].iter().any(|t| same_sid(owner, t))
}

fn check_owner(h: HANDLE, sid: &str, path: &Path) -> io::Result<()> {
    keeps_acls(h, path)?;
    let cur = Sd::read(h)?;
    let owner = cur.strip_prefix("O:").and_then(|r| r.split("D:").next()).unwrap_or("");
    if !trusted_owner(owner, sid) {
        return Err(denied(format!("{} is owned by another account ({owner}); not using it", path.display())));
    }
    Ok(())
}

fn open(path: &Path, access: u32, flags: u32) -> io::Result<Handle> {
    let h = unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(Handle(h))
    }
}

fn info(h: HANDLE) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut i) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(i)
}

fn owner_of(h: HANDLE) -> io::Result<String> {
    let cur = Sd::read(h)?;
    Ok(cur.strip_prefix("O:").and_then(|r| r.split("D:").next()).unwrap_or("").to_string())
}

pub fn secure_existing(path: &Path, dir: bool) -> io::Result<()> {
    let want = Sd::new(dir)?;
    let not_ours = |e: io::Error| {
        if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            denied(format!(
                "{} does not give you full control (made by hand or by another program?), so uvsign cannot make it private. Delete it and let uvsign create it, or use another UVSIGN_HOME",
                path.display()
            ))
        } else {
            e
        }
    };
    // WRITE_OWNER only when needed: a hand-made folder under C:\ grants Modify, which lacks it.
    let h = open(path, READ_CONTROL | WRITE_DAC, FILE_FLAG_BACKUP_SEMANTICS).map_err(not_ours)?;
    check_owner(h.0, &want.sid, path)?;
    let mut what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    let h = if same_sid(&owner_of(h.0)?, &want.sid) {
        h
    } else {
        what |= OWNER_SECURITY_INFORMATION;
        drop(h);
        open(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER, FILE_FLAG_BACKUP_SEMANTICS).map_err(not_ours)?
    };
    check_owner(h.0, &want.sid, path)?;
    let (owner, dacl) = want.owner_and_dacl()?;
    let rc = unsafe { SetSecurityInfo(h.0, SE_FILE_OBJECT, what, owner, std::ptr::null_mut(), dacl, std::ptr::null()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    want.verify(h.0, path)
}

/// Junctions on the way and the parent must belong to the user or the system, or they can be re-pointed mid-run.
fn check_path(dir: &Path, sid: &str) -> io::Result<()> {
    for p in dir.ancestors().filter(|p| !p.as_os_str().is_empty() && p.exists()) {
        let h = open(p, READ_CONTROL, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)?;
        if info(h.0)?.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            check_owner(h.0, sid, p)?;
        }
    }
    if let Some(anchor) = dir.parent().and_then(|d| d.ancestors().find(|p| !p.as_os_str().is_empty() && p.exists())) {
        let h = open(anchor, READ_CONTROL, FILE_FLAG_BACKUP_SEMANTICS)?;
        check_owner(h.0, sid, anchor)?;
    }
    Ok(())
}

pub fn private_dir(dir: &Path) -> io::Result<()> {
    let sd = Sd::new(true)?;
    check_path(dir, &sd.sid)?;
    let missing: Vec<&Path> = dir.ancestors().take_while(|p| !p.as_os_str().is_empty() && !p.exists()).collect();
    for p in missing.into_iter().rev() {
        let sa = sd.attrs();
        if unsafe { CreateDirectoryW(wide(p.as_os_str()).as_ptr(), &sa) } == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(e);
            }
        }
    }
    secure_existing(dir, true)?;
    // Entries planted before the folder was private stay reachable by full path: refuse them.
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        let h = open(&p, READ_CONTROL, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .map_err(|e| denied(format!("{} cannot be checked ({e}); remove it", p.display())))?;
        check_owner(h.0, &sd.sid, &p)?;
        drop(h);
        if is_stale_temp(&p) {
            let _ = std::fs::remove_file(&p);
        }
    }
    Ok(())
}

fn is_stale_temp(p: &Path) -> bool {
    let Some(n) = p.file_name().and_then(|n| n.to_str()) else { return false };
    let Some(mid) = n.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) else { return false };
    let hex = mid.rsplit('.').next().unwrap_or("");
    let old = std::fs::symlink_metadata(p)
        .ok()
        .filter(|m| m.is_file())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|d| d.as_secs() > 600);
    hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) && mid.len() > 17 && old
}

fn private_temp(dir: &Path, name: &std::ffi::OsStr, data: &[u8]) -> io::Result<PathBuf> {
    let tmp = dir.join(format!(".{}.{}.tmp", name.to_string_lossy(), *crate::keys::random_hex(8)));
    let sd = Sd::new(false)?;
    let sa = sd.attrs();
    let h = unsafe {
        CreateFileW(wide(tmp.as_os_str()).as_ptr(), FILE_GENERIC_WRITE | READ_CONTROL, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, std::ptr::null_mut())
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut f = unsafe { std::fs::File::from_raw_handle(h as _) };
    let written = sd.verify(h, &tmp).and_then(|()| f.write_all(data)).and_then(|()| f.sync_all());
    drop(f);
    match written {
        Ok(()) => Ok(tmp),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    private_dir(dir)?;
    let name = path.file_name().ok_or_else(|| io::Error::other("no file name"))?;
    let tmp = private_temp(dir, name, data)?;
    // std's rename has POSIX semantics on Windows 10 1809+ and replaces an open target.
    let moved = std::fs::rename(&tmp, path);
    if moved.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    moved
}

/// Like `write_private`, but leaves the folder's own access list alone.
pub fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| io::Error::other("no file name"))?;
    let tmp = private_temp(dir, name, data)?;
    let moved = std::fs::rename(&tmp, path);
    if moved.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    moved
}

/// alloy writes with plain std::fs and would inherit the folder's ACL, so it writes into a private staging folder.
pub fn new_keystore_via_staging<T>(path: &Path, make: impl FnOnce(&Path, &str) -> Result<T, crate::keys::KeyError>) -> Result<T, crate::keys::KeyError> {
    use crate::keys::KeyError;
    let dir = path.parent().ok_or(KeyError::Io)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(KeyError::Io)?;
    let base = local_app_data().ok_or(KeyError::Io)?.join("Temp");
    clean_staging(&base);
    let stage = base.join(format!("uvsign-ks-{}", *crate::keys::random_hex(8)));
    private_dir(&stage).map_err(|_| KeyError::Io)?;
    let made = make(&stage, name).and_then(|t| {
        let bytes = zeroize::Zeroizing::new(std::fs::read(stage.join(name)).map_err(|_| KeyError::Io)?);
        Ok((t, bytes))
    });
    let _ = std::fs::remove_dir_all(&stage);
    let (t, bytes) = made?;
    private_dir(dir).map_err(|_| KeyError::Io)?;
    let tmp = private_temp(dir, path.file_name().unwrap(), &bytes).map_err(|_| KeyError::Io)?;
    // No MOVEFILE_REPLACE_EXISTING: an existing keystore is never replaced.
    if unsafe { MoveFileExW(wide(tmp.as_os_str()).as_ptr(), wide(path.as_os_str()).as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        let _ = std::fs::remove_file(&tmp);
        return Err(KeyError::Io);
    }
    private_dir(dir).and_then(|()| secure_existing(path, false)).map_err(|_| KeyError::Io)?;
    Ok(t)
}

fn clean_staging(base: &Path) {
    let Ok(rd) = std::fs::read_dir(base) else { return };
    for e in rd.flatten() {
        let old = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).is_some_and(|d| d.as_secs() > 600);
        if e.file_name().to_string_lossy().starts_with("uvsign-ks-") && old {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// `%LOCALAPPDATA%` from the shell, not the environment.
pub fn local_app_data() -> Option<PathBuf> {
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, std::ptr::null_mut(), &mut p);
        let out = (hr >= 0 && !p.is_null()).then(|| PathBuf::from(from_wide(p)));
        CoTaskMemFree(p as *const _);
        out
    }
}

pub fn enable_vt(stderr: bool) -> bool {
    unsafe {
        let h = GetStdHandle(if stderr { STD_ERROR_HANDLE } else { STD_OUTPUT_HANDLE });
        let mut mode = 0;
        if h.is_null() || GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 || SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::{canonical_sid, same_sid, sddl_matches};

    #[test]
    fn sddl_aliases_compare_as_sids() {
        let la = canonical_sid("LA").unwrap();
        assert!(la.starts_with("S-1-5-21-") && la.ends_with("-500"), "{la}");
        assert!(same_sid("SY", "S-1-5-18") && same_sid("BA", "S-1-5-32-544") && same_sid(&la, "LA"));
        assert!(!same_sid("LA", "BA") && !same_sid("", "") && !same_sid("XX", "XX"));

        // What GetSecurityInfo gives back when uvsign runs as the built-in Administrator.
        assert!(sddl_matches("O:LAD:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)", &la, true));
        assert!(sddl_matches(&format!("O:{la}D:P(A;;FA;;;LA)(A;;FA;;;S-1-5-18)"), "LA", false));

        // Still strict: another owner, another trustee, an extra or missing entry,
        // inheritance not cut, wrong rights or flags, an unknown alias.
        let other = "S-1-5-21-1-2-3-1001";
        assert!(!sddl_matches("O:LAD:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)", other, true));
        assert!(!sddl_matches("O:BAD:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FR;;;WD)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(A;OICI;FA;;;LA)", &la, true));
        assert!(!sddl_matches("O:LAD:AI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(A;OICI;FR;;;LA)(A;OICI;FA;;;SY)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(A;;FA;;;LA)(A;;FA;;;SY)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(A;OICI;FA;;;XX)(A;OICI;FA;;;SY)", &la, true));
        assert!(!sddl_matches("O:LAD:PAI(D;OICI;FA;;;WD)(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)", &la, true));
    }
}
