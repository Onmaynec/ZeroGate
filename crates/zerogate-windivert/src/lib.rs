//! Адаптер WinDivert 2.2.2 (Windows x64). Нативные вызовы изолированы в windows.rs.
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
};
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
use zerogate_core::{Config, Stats};
use zerogate_platform::BackendError;

pub const DLL_SHA256: &str = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
pub const SYS_SHA256: &str = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";
fn open_verified(path: &Path, size: u64, expected: &str) -> Result<File, BackendError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let mut file = options
        .open(path)
        .map_err(|e| BackendError(format!("{}: {e}", path.display())))?;
    let meta = file.metadata().map_err(|e| BackendError(e.to_string()))?;
    if !meta.is_file() || meta.len() != size {
        return Err(BackendError(format!(
            "{}: неожиданный размер или тип файла",
            path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    (&mut file)
        .take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| BackendError(e.to_string()))?;
    if bytes.len() != size as usize || format!("{:x}", Sha256::digest(&bytes)) != expected {
        return Err(BackendError(format!(
            "{}: контрольная сумма не соответствует WinDivert 2.2.2 x64",
            path.display()
        )));
    }
    Ok(file)
}
struct VerifiedFiles {
    #[allow(dead_code)]
    dll: File,
    #[allow(dead_code)]
    sys: File,
    dir: PathBuf,
}
fn verified_files(dir: &Path) -> Result<VerifiedFiles, BackendError> {
    let dir = dir
        .canonicalize()
        .map_err(|e| BackendError(format!("Каталог драйвера {}: {e}", dir.display())))?;
    let dll = open_verified(&dir.join("WinDivert.dll"), 47616, DLL_SHA256)?;
    let sys = open_verified(&dir.join("WinDivert64.sys"), 94144, SYS_SHA256)?;
    Ok(VerifiedFiles { dll, sys, dir })
}
/// Проверка файлов не загружает DLL и не запускает драйвер.
pub fn verify_driver_dir(dir: &Path) -> Result<PathBuf, BackendError> {
    Ok(verified_files(dir)?.dir)
}

pub fn supported() -> bool {
    cfg!(all(target_os = "windows", target_arch = "x86_64"))
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod windows;
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub use windows::{is_elevated, run, status};
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
pub fn is_elevated() -> Result<bool, BackendError> {
    Err(BackendError(
        "Windows token elevation is unavailable".into(),
    ))
}
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
pub fn run(_: &Config, _: &Path) -> Result<Stats, BackendError> {
    Err(BackendError(
        "Живой перехват доступен только на Windows x64".into(),
    ))
}
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
pub fn status() -> Result<bool, BackendError> {
    Err(BackendError(
        "Статус живого движка доступен только на Windows x64".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_missing_or_untrusted_driver() {
        let path =
            std::env::temp_dir().join(format!("zerogate-driver-test-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        assert!(verify_driver_dir(&path).is_err());
        std::fs::write(path.join("WinDivert.dll"), vec![0; 47616]).unwrap();
        assert!(verify_driver_dir(&path).is_err());
        std::fs::remove_dir_all(path).unwrap();
    }
}
