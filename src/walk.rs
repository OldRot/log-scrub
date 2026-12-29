use std::fs;
use std::path::{Path, PathBuf};

pub fn is_binary(bytes: &[u8]) -> bool {
    if bytes.contains(&0) { return true; }
    // check first 8KB for invalid utf8
    let sample = if bytes.len() > 8192 { &bytes[..8192] } else { bytes };
    std::str::from_utf8(sample).is_err()
}

pub fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        out.push(root.to_path_buf());
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if name == ".git" || name == "target" || name == "node_modules" { continue; }
                stack.push(path);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

pub fn read_text(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if is_binary(&bytes) { return None; }
    String::from_utf8(bytes).ok()
}
