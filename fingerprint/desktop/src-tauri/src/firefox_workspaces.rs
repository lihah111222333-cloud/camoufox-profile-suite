// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native Unix menu only. No browser data is inspected: the only files this
//! module reads are its own registration receipts and directory markers.
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const ROOT: &str = "firefox-workspaces";
const MARKER: &str = ".studio-workspace-v1";

fn rejected() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "untrusted Firefox workspace")
}

fn uid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX geteuid has no arguments, preconditions or failure mode.
    unsafe { geteuid() }
}

fn random_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn mkdir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    match mkdir(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity(u64, u64);

fn directory(path: &Path, private: bool) -> io::Result<Identity> {
    let m = fs::symlink_metadata(path)?;
    let forbidden = if private { 0o077 } else { 0o022 };
    if !m.is_dir() || m.uid() != uid() || m.mode() & forbidden != 0 {
        return Err(rejected());
    }
    Ok(Identity(m.dev(), m.ino()))
}

fn check_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.parent().is_none()
        || path.components().any(|c| c == std::path::Component::ParentDir)
    {
        return Err(rejected());
    }
    for ancestor in path.ancestors() {
        if !fs::symlink_metadata(ancestor)?.is_dir() {
            return Err(rejected());
        }
    }
    Ok(())
}

fn new_file(path: &Path, value: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(value.as_bytes())?;
    file.sync_all()
}

fn read_file(path: &Path) -> io::Result<String> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o077 != 0 || m.nlink() != 1 || m.len() > 160 {
        return Err(rejected());
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (m.dev(), m.ino()) {
        return Err(rejected());
    }
    let mut text = String::new();
    file.take(161).read_to_string(&mut text)?;
    Ok(text)
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    identity: Identity,
}

impl Store {
    /// Caller supplies Tauri's app_local_data_dir, never web or user input.
    pub fn open(app_dir: PathBuf) -> io::Result<Self> {
        let parent = app_dir.parent().ok_or_else(rejected)?;
        check_path(parent)?;
        directory(parent, false)?;
        if app_dir.file_name().is_none() { return Err(rejected()); }
        ensure_dir(&app_dir)?;
        directory(&app_dir, false)?;
        let root = app_dir.join(ROOT);
        ensure_dir(&root)?;
        let identity = directory(&root, true)?;
        Ok(Self { root, identity })
    }

    fn check(&self) -> io::Result<()> {
        check_path(&self.root)?;
        let app_dir = self.root.parent().ok_or_else(rejected)?;
        directory(app_dir.parent().ok_or_else(rejected)?, false)?;
        directory(app_dir, false)?;
        if directory(&self.root, true)? != self.identity { return Err(rejected()); }
        Ok(())
    }

    pub fn list(&self) -> io::Result<Vec<String>> {
        self.check()?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".receipt")) {
                if valid_id(id) && entry.file_type()?.is_file() {
                    ids.push(id.to_owned());
                }
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub fn create(&self) -> io::Result<String> {
        self.check()?;
        let id = random_id()?;
        let nonce = random_id()?;
        let path = self.root.join(&id);
        // Exclusive creation only. Never repair, adopt or delete a directory,
        // even if a previous creation was interrupted before registration.
        mkdir(&path)?;
        let Identity(dev, ino) = directory(&path, true)?;
        new_file(&path.join(MARKER), &nonce)?;
        new_file(&self.root.join(format!("{id}.receipt")), &format!("v1:{id}:{dev}:{ino}:{nonce}"))?;
        Ok(id)
    }

    /// Call immediately before native launch. A path cannot protect against
    /// a malicious process with the same uid replacing it after this check.
    pub fn resolve(&self, id: &str) -> io::Result<PathBuf> {
        if !valid_id(id) { return Err(rejected()); }
        self.check()?;
        let receipt = read_file(&self.root.join(format!("{id}.receipt")))?;
        let path = self.root.join(id);
        let Identity(dev, ino) = directory(&path, true)?;
        let prefix = format!("v1:{id}:{dev}:{ino}:");
        let nonce = receipt.strip_prefix(&prefix).filter(|s| valid_id(s)).ok_or_else(rejected)?;
        if read_file(&path.join(MARKER))? != nonce || directory(&path, true)? != Identity(dev, ino) {
            return Err(rejected());
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap().join(random_id().unwrap());
            mkdir(&root).unwrap();
            Self(root)
        }

        fn app(&self) -> PathBuf { self.0.join("test-app") }

        fn store(&self) -> Store { Store::open(self.app()).unwrap() }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn distinct_private_directories_survive_reopen() {
        let tmp = Temp::new();
        let store = tmp.store();
        let first = store.create().unwrap();
        let second = store.create().unwrap();
        assert_ne!(first, second);
        let path = store.resolve(&first).unwrap();
        assert_eq!(path, tmp.app().join(ROOT).join(&first));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700);
        let reopened = tmp.store();
        assert_eq!(reopened.resolve(&first).unwrap(), path);
        assert_ne!(reopened.resolve(&second).unwrap(), path);
        assert_eq!(reopened.list().unwrap().len(), 2);
    }

    #[test]
    fn traversal_unknown_and_missing_paths_do_not_create_or_adopt() {
        let tmp = Temp::new();
        let store = tmp.store();
        for bad in ["", "..", "../other", "/", "0000000000000000000000000000000Z"] {
            assert!(store.resolve(bad).is_err());
        }
        let orphan = random_id().unwrap();
        mkdir(&store.root.join(&orphan)).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.resolve(&orphan).is_err());
        let id = store.create().unwrap();
        let path = store.resolve(&id).unwrap();
        let moved = tmp.0.join("moved");
        fs::rename(&path, &moved).unwrap();
        assert!(store.resolve(&id).is_err());
        assert!(!path.exists());
        symlink(&moved, &path).unwrap();
        assert!(store.resolve(&id).is_err());
        fs::remove_file(&path).unwrap();
        mkdir(&path).unwrap();
        fs::copy(moved.join(MARKER), path.join(MARKER)).unwrap();
        assert!(tmp.store().resolve(&id).is_err());
    }

    #[test]
    fn receipts_and_markers_must_be_original_private_files() {
        let tmp = Temp::new();
        let store = tmp.store();
        let id = store.create().unwrap();
        let path = store.resolve(&id).unwrap();
        let marker = path.join(MARKER);
        let saved = tmp.0.join("saved");
        fs::rename(&marker, &saved).unwrap();
        assert!(store.resolve(&id).is_err());
        symlink(&saved, &marker).unwrap();
        assert!(store.resolve(&id).is_err());
        fs::remove_file(&marker).unwrap();
        fs::hard_link(&saved, &marker).unwrap();
        assert!(store.resolve(&id).is_err());
        fs::remove_file(&saved).unwrap();
        assert!(store.resolve(&id).is_ok());
        let receipt = store.root.join(format!("{id}.receipt"));
        fs::rename(&receipt, &saved).unwrap();
        symlink(&saved, &receipt).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.resolve(&id).is_err());
    }

    #[test]
    fn linked_or_permissive_roots_fail_closed() {
        let tmp = Temp::new();
        let link = tmp.0.join("linked");
        symlink(&tmp.0, &link).unwrap();
        assert!(Store::open(link.join("test-app")).is_err());
        assert!(Store::open(link).is_err());
        let store = tmp.store();
        let id = store.create().unwrap();
        fs::set_permissions(&store.root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store.create().is_err());
        assert!(store.resolve(&id).is_err());
        assert!(Store::open(tmp.app()).is_err());
        let moved = tmp.0.join("moved");
        fs::rename(&store.root, &moved).unwrap();
        mkdir(&store.root).unwrap();
        assert!(store.list().is_err());
        fs::remove_dir(&store.root).unwrap();
        symlink(&moved, &store.root).unwrap();
        assert!(Store::open(tmp.app()).is_err());
        assert!(store.resolve(&id).is_err());
    }
}
