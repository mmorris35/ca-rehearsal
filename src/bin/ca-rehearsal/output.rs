//! The output folder: refused when it exists and is not empty (unless `--force`); on Unix the
//! folder is mode 0700 and every file 0600. A file name that is a link is refused.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputError {
    NotEmpty(PathBuf),
    NotAFolder(PathBuf),
    NotAFile(PathBuf),
    Io { path: PathBuf, message: String },
}

impl fmt::Display for OutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputError::NotEmpty(p) => write!(
                f,
                "{} exists and is not empty; choose an empty or new folder, or pass --force",
                p.display()
            ),
            OutputError::NotAFolder(p) => write!(f, "{} exists and is not a folder", p.display()),
            OutputError::NotAFile(p) => {
                write!(f, "{} exists and is not a plain file", p.display())
            }
            OutputError::Io { path, message } => write!(f, "{}: {message}", path.display()),
        }
    }
}

fn io_error(path: &Path, e: std::io::Error) -> OutputError {
    OutputError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), OutputError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| io_error(path, e))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), OutputError> {
    Ok(())
}

#[cfg(unix)]
fn create_folder(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_folder(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

/// Creates the folder (0700 on Unix), or accepts an existing empty one, or with `force` an
/// existing one with files in it.
pub fn prepare(dir: &Path, force: bool) -> Result<(), OutputError> {
    match fs::symlink_metadata(dir) {
        Ok(m) => {
            if !m.is_dir() {
                return Err(OutputError::NotAFolder(dir.to_path_buf()));
            }
            let mut entries = fs::read_dir(dir).map_err(|e| io_error(dir, e))?;
            if entries.next().is_some() && !force {
                return Err(OutputError::NotEmpty(dir.to_path_buf()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            create_folder(dir).map_err(|e| io_error(dir, e))?;
        }
        Err(e) => return Err(io_error(dir, e)),
    }
    set_mode(dir, 0o700)
}

/// The class-page folder inside the output folder: created 0700 when absent; refused when it is a
/// symlink or not a folder. With `force`, the class pages an earlier run wrote there
/// (`class-*.html`, the only names the tool writes in it) are removed first, so a folder never
/// carries another run's rows; any other file is left alone.
pub fn prepare_details(dir: &Path, sub: &str, force: bool) -> Result<(), OutputError> {
    let d = dir.join(sub);
    match fs::symlink_metadata(&d) {
        Ok(m) => {
            if !m.is_dir() {
                return Err(OutputError::NotAFolder(d));
            }
            if force {
                for e in fs::read_dir(&d).map_err(|e| io_error(&d, e))?.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    let ours = name.starts_with("class-") && name.ends_with(".html");
                    if ours && e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                        fs::remove_file(e.path()).map_err(|err| io_error(&e.path(), err))?;
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            create_folder(&d).map_err(|e| io_error(&d, e))?;
        }
        Err(e) => return Err(io_error(&d, e)),
    }
    set_mode(&d, 0o700)
}

/// Writes one file (0600 on Unix), replacing a plain file of the same name.
pub fn write(dir: &Path, name: &str, text: &str) -> Result<(), OutputError> {
    let path = dir.join(name);
    if let Ok(m) = fs::symlink_metadata(&path) {
        if !m.is_file() {
            return Err(OutputError::NotAFile(path));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|e| io_error(&path, e))?;
    set_mode(&path, 0o600)?;
    file.write_all(text.as_bytes())
        .map_err(|e| io_error(&path, e))
}
