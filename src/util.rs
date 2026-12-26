use anyhow::{Context, Result};
use base64::prelude::*;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// 创建仅当前用户可访问的私有目录（Unix 上权限为 0700）。
/// 只应用于 Agent Switch 自己拥有的目录，不应用于父级共享目录。
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("Failed to create private directory: {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to set private permissions: {}", path.display()))?;
    }
    Ok(())
}

/// Write data to file atomically using a temporary file in the same directory,
/// setting restrictive permissions (0600 on Unix) to protect sensitive credentials.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory: {}", parent.display()))?;
    }

    // 随机临时文件名；遇到极小概率碰撞时重试，避免覆盖任何已有文件。
    let mut opened = None;
    for _ in 0..8 {
        let temp_path = path.with_extension(format!("tmp.{}", rand::random::<u64>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temp_path) {
            Ok(file) => {
                opened = Some((temp_path, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to create temporary file: {}", temp_path.display())
                });
            }
        }
    }
    let (temp_path, mut file) = opened.ok_or_else(|| {
        anyhow::anyhow!(
            "Failed to create a unique temporary file for {}",
            path.display()
        )
    })?;

    let result = (|| -> Result<()> {
        file.write_all(data)
            .with_context(|| format!("Failed to write temporary file: {}", temp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("Failed to sync temporary file: {}", temp_path.display()))?;
        drop(file);

        replace_file(&temp_path, path).with_context(|| {
            format!(
                "Failed to atomically rename {} to {}",
                temp_path.display(),
                path.display()
            )
        })
    })();

    if let Err(error) = result {
        // 失败时不得遗留可能包含明文或密文的临时文件。
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    #[cfg(unix)]
    sync_parent_dir(path)?;

    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<()> {
    let parent = path.parent().or_else(|| Some(Path::new("."))).unwrap();
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("Failed to sync parent directory for {}", path.display()))
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::rename(from, to)
}

#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let from: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Decode the payload of a JWT token (middle segment) without validating the signature.
pub fn decode_jwt_payload(jwt: &str) -> Option<serde_json::Value> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() < 2 {
        return None;
    }

    let unpadded = parts[1].trim_end_matches('=');
    let decoded = BASE64_URL_SAFE_NO_PAD.decode(unpadded).ok()?;
    serde_json::from_slice(&decoded).ok()
}

/// Format relative time or RFC3339 timestamp
pub fn format_time_rfc3339(dt: &chrono::DateTime<chrono::Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// Global lock used across tests when mutating process environment variables
#[cfg(test)]
pub static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_atomic_write() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("sub/target.txt");
        let data = b"hello secure world";
        atomic_write(&target, data).unwrap();
        assert_eq!(fs::read(&target).unwrap(), data);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn test_atomic_write_replaces_existing_file_with_private_permissions() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target.txt");
        fs::write(&target, b"old").unwrap();
        atomic_write(&target, b"new-secret").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn test_decode_jwt_payload() {
        // Simple JWT: {"sub":"1234567890","email":"test@example.com"}
        let header = BASE64_URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
        let payload = BASE64_URL_SAFE_NO_PAD
            .encode(b"{\"sub\":\"1234567890\",\"email\":\"test@example.com\"}");
        let jwt = format!("{}.{}.fake_sig", header, payload);

        let parsed = decode_jwt_payload(&jwt).unwrap();
        assert_eq!(parsed["sub"], "1234567890");
        assert_eq!(parsed["email"], "test@example.com");
    }
}
