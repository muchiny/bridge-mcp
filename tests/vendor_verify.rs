//! `scripts/vendor_verify.py` tells a vendored tree that is the one
//! `Cargo.lock` names from one that is not.
//!
//! `make vendor`, `make vendor-check` and the `vendor` CI job rely on that
//! script to say that `vendor/` holds the sources the lock pins. These tests
//! build a small lock and the tree it names, alter the tree one way at a
//! time, and read what the script answers.
//!
//! They need `python3` on the `PATH`, 3.11 or later, as the script does: it
//! reads the lock with `tomllib`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

fn sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut hex = String::new();
    for byte in hasher.finalize().as_slice() {
        write!(hex, "{byte:02x}").expect("writing to a String");
    }
    hex
}

/// A registry package of the lock: its name, its version, and its files as
/// a path and a content each.
struct Package {
    name: &'static str,
    version: &'static str,
    files: [(&'static str, &'static str); 2],
}

/// The two registry packages of the lock.
const PACKAGES: [Package; 2] = [
    Package {
        name: "alpha",
        version: "1.0.0",
        files: [
            ("Cargo.toml", "[package]\nname = \"alpha\"\n"),
            ("src/lib.rs", "pub fn alpha() {}\n"),
        ],
    },
    Package {
        name: "beta",
        version: "0.2.1",
        files: [
            ("Cargo.toml", "[package]\nname = \"beta\"\n"),
            ("src/lib.rs", "pub fn beta() {}\n"),
        ],
    },
];

/// What stands for the checksum of the archive of a package.
fn archive_checksum(name: &str, version: &str) -> String {
    sha256(format!("the archive of {name} {version}").as_bytes())
}

/// What the script answered.
#[derive(Debug)]
struct Answer {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Answer {
    /// The digest of the tree, when the script printed one.
    fn digest(&self) -> Option<&str> {
        self.stdout
            .lines()
            .find_map(|line| line.strip_prefix("vendor-verify: tree sha256 "))
    }
}

/// A lock, and beside it the tree the lock names: the two packages above,
/// and the crate that depends on them, which comes from no registry.
struct Vendored {
    dir: tempfile::TempDir,
}

impl Vendored {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mut lock =
            String::from("version = 4\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\n");
        for Package {
            name,
            version,
            files,
        } in PACKAGES
        {
            let checksum = archive_checksum(name, version);
            write!(
                lock,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                 checksum = \"{checksum}\"\n"
            )
            .expect("writing to a String");

            let root = dir.path().join("vendor").join(format!("{name}-{version}"));
            let mut listed = serde_json::Map::new();
            for (path, content) in files {
                let file = root.join(path);
                fs::create_dir_all(file.parent().expect("a file has a parent"))
                    .expect("the directory of a file");
                fs::write(&file, content).expect("a file of the package");
                listed.insert(path.to_owned(), sha256(content.as_bytes()).into());
            }
            let checksums = serde_json::json!({ "files": listed, "package": checksum });
            fs::write(root.join(".cargo-checksum.json"), checksums.to_string())
                .expect("the checksums of the package");
        }
        fs::write(dir.path().join("Cargo.lock"), lock).expect("the lock");
        Self { dir }
    }

    fn lock(&self) -> PathBuf {
        self.dir.path().join("Cargo.lock")
    }

    /// A path of the tree.
    fn vendor(&self, path: &str) -> PathBuf {
        self.dir.path().join("vendor").join(path)
    }

    /// Change what the checksums of `package` declare.
    fn redeclare(&self, package: &str, change: impl FnOnce(&mut serde_json::Value)) {
        let path = self.vendor(package).join(".cargo-checksum.json");
        let mut declared: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("the checksums")).expect("JSON");
        change(&mut declared);
        fs::write(&path, declared.to_string()).expect("the checksums, rewritten");
    }

    fn verify(&self) -> Answer {
        verify(&self.lock(), &self.vendor(""))
    }
}

fn verify(lock: &Path, vendor: &Path) -> Answer {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/vendor_verify.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg("--lock")
        .arg(lock)
        .arg("--vendor")
        .arg(vendor)
        .output()
        .expect("python3 must be on PATH: scripts/vendor_verify.py is what these tests run");
    Answer {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The tree does not match: exit 1, the fault named on stderr, no digest.
#[track_caller]
fn refused(answer: &Answer, fault: &str) {
    assert_eq!(answer.code, Some(1), "{answer:?}");
    assert!(answer.stderr.contains(fault), "{answer:?}");
    assert_eq!(answer.digest(), None, "{answer:?}");
}

/// The tree the lock names passes, and is summed up in one digest that is
/// the same each time it is taken.
#[test]
fn the_tree_the_lock_names_passes_and_has_one_digest() {
    let tree = Vendored::new();

    let answer = tree.verify();
    assert_eq!(answer.code, Some(0), "{answer:?}");
    assert!(
        answer
            .stdout
            .contains("2 package(s), each the one Cargo.lock names"),
        "{answer:?}"
    );
    let digest = answer.digest().expect("a digest");
    assert_eq!(digest.len(), 64, "{digest}");

    assert_eq!(tree.verify().digest(), Some(digest));
    assert_eq!(Vendored::new().verify().digest(), Some(digest));
}

/// A file altered after vendoring no longer has the hash its package
/// declares for it.
#[test]
fn a_file_changed_after_vendoring_is_caught() {
    let tree = Vendored::new();
    fs::write(
        tree.vendor("alpha-1.0.0/src/lib.rs"),
        "pub fn alpha() { evil() }\n",
    )
    .expect("the file, altered");

    refused(
        &tree.verify(),
        "alpha-1.0.0: src/lib.rs does not have the checksum",
    );
}

/// A file that no checksum lists is not part of the package, and a listed
/// file that is gone is missing from it.
#[test]
fn a_file_added_or_removed_is_caught() {
    let added = Vendored::new();
    fs::write(added.vendor("beta-0.2.1/build.rs"), "fn main() {}\n").expect("a file, added");
    refused(&added.verify(), "beta-0.2.1: build.rs is not listed");

    let removed = Vendored::new();
    fs::remove_file(removed.vendor("beta-0.2.1/src/lib.rs")).expect("a file, removed");
    refused(&removed.verify(), "beta-0.2.1: src/lib.rs is listed");
}

/// The tree holds the packages of the lock, all of them and no other.
#[test]
fn a_package_too_many_or_too_few_is_caught() {
    let more = Vendored::new();
    fs::create_dir_all(more.vendor("gamma-3.0.0")).expect("a directory");
    fs::write(
        more.vendor("gamma-3.0.0/.cargo-checksum.json"),
        r#"{"files":{},"package":"00"}"#,
    )
    .expect("checksums");
    refused(
        &more.verify(),
        "gamma-3.0.0: vendored, and not a registry package of the lock",
    );

    let fewer = Vendored::new();
    fs::remove_dir_all(fewer.vendor("alpha-1.0.0")).expect("a package, removed");
    refused(
        &fewer.verify(),
        "alpha-1.0.0: a registry package of the lock, and not vendored",
    );

    // Another version of a package of the lock is another package.
    let other = Vendored::new();
    fs::rename(other.vendor("alpha-1.0.0"), other.vendor("alpha-1.0.1")).expect("renamed");
    let answer = other.verify();
    refused(&answer, "alpha-1.0.1: vendored");
    assert!(answer.stderr.contains("alpha-1.0.0: a registry package"));
}

/// A package whose declared archive is not the archive of the lock is
/// another package under the same name.
#[test]
fn a_package_that_is_not_the_archive_of_the_lock_is_caught() {
    let tree = Vendored::new();
    tree.redeclare("beta-0.2.1", |declared| {
        declared["package"] = sha256(b"another archive").into();
    });

    refused(&tree.verify(), "beta-0.2.1: package checksum");
}

/// A symbolic link is refused, whatever it points at: what is read through
/// it is not in the tree.
#[cfg(unix)]
#[test]
fn a_symbolic_link_is_refused() {
    let tree = Vendored::new();
    let file = tree.vendor("alpha-1.0.0/src/lib.rs");
    let elsewhere = tree.dir.path().join("elsewhere.rs");
    fs::rename(&file, &elsewhere).expect("the file, moved out of the tree");
    std::os::unix::fs::symlink(&elsewhere, &file).expect("a link in its place");

    refused(&tree.verify(), "alpha-1.0.0: src/lib.rs is a symbolic link");
}

/// What lies beside the packages is not a package.
#[test]
fn a_file_beside_the_packages_is_refused() {
    let tree = Vendored::new();
    fs::write(tree.vendor("notes.txt"), "not a package\n").expect("a file");

    refused(&tree.verify(), "notes.txt: not a directory");
}

/// A package without checksums, or with checksums that are not what cargo
/// writes, cannot be checked: that is a fault, not a pass.
#[test]
fn a_package_whose_checksums_cannot_be_read_is_caught() {
    let absent = Vendored::new();
    fs::remove_file(absent.vendor("alpha-1.0.0/.cargo-checksum.json")).expect("removed");
    refused(
        &absent.verify(),
        "alpha-1.0.0: .cargo-checksum.json cannot be read",
    );

    let shapeless = Vendored::new();
    shapeless.redeclare("alpha-1.0.0", |declared| {
        declared["files"] = serde_json::json!(["src/lib.rs"]);
    });
    refused(&shapeless.verify(), "alpha-1.0.0: `files` of");
}

/// A tree or a lock that cannot be read is told apart from a tree that does
/// not match: exit 2, and nothing is called verified.
#[test]
fn what_cannot_be_read_is_not_a_tree_that_does_not_match() {
    let tree = Vendored::new();

    let no_tree = verify(&tree.lock(), &tree.dir.path().join("nowhere"));
    assert_eq!(no_tree.code, Some(2), "{no_tree:?}");
    assert!(no_tree.stderr.contains("is not a directory"), "{no_tree:?}");

    let no_lock = verify(&tree.dir.path().join("Nothing.lock"), &tree.vendor(""));
    assert_eq!(no_lock.code, Some(2), "{no_lock:?}");

    fs::write(tree.lock(), "this is not [toml").expect("a lock that is not one");
    let not_a_lock = tree.verify();
    assert_eq!(not_a_lock.code, Some(2), "{not_a_lock:?}");
    assert_eq!(not_a_lock.digest(), None);
}

/// The limit the script states: nothing here downloads an archive again, so
/// a file rewritten together with its entry passes. Only its digest tells:
/// it is no longer the digest of the tree the registry gives.
#[test]
fn a_file_and_its_entry_rewritten_together_pass_and_change_the_digest() {
    let tree = Vendored::new();
    let honest = tree.verify();
    let honest = honest.digest().expect("a digest");

    let altered = "pub fn alpha() { evil() }\n";
    fs::write(tree.vendor("alpha-1.0.0/src/lib.rs"), altered).expect("the file, altered");
    tree.redeclare("alpha-1.0.0", |declared| {
        declared["files"]["src/lib.rs"] = sha256(altered.as_bytes()).into();
    });

    let answer = tree.verify();
    assert_eq!(answer.code, Some(0), "{answer:?}");
    let digest = answer.digest().expect("a digest");
    assert_ne!(digest, honest);
}
