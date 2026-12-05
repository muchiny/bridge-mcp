//! The threat model points at code that exists.
//!
//! `docs/threat-model.md` names, for each threat, the code that answers it
//! and the tests that pin that code. A document like that rots without a
//! sound: a function is renamed, a test is deleted, and its row still reads
//! as covered. These tests fail when a pointer of the document leads
//! nowhere, and when a row claims more than its own cells support.
//!
//! What they do not check: that a control does what its row says. That is a
//! review, made when a row is written and at each review trigger the model
//! lists.
//!
//! # Pointers
//!
//! A code span of the document is a pointer when it names a file of this
//! repository: `` `src/mcp/request_state.rs` `` must exist. Followed by
//! `::name`, the file must also contain `name` as a whole word, and in the
//! `Tests` column `name` must be a test of the file: a `fn name(` under
//! `#[test]` or `#[tokio::test…]` that no attribute ignores, not a mention.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "test code computes in the open, and the test profile fails a test that overflows"
)]

use std::collections::BTreeSet;
use std::path::Path;

const MODEL: &str = "docs/threat-model.md";

/// The directories a pointer may start with.
const ROOTS: [&str; 11] = [
    "src/",
    "tests/",
    "fuzz/",
    "scripts/",
    "docs/",
    "crates/",
    "plugin/",
    "config/",
    "supply-chain/",
    ".github/",
    ".cargo/",
];

/// The files at the top of the repository a pointer may name.
const TOP_FILES: [&str; 15] = [
    "Cargo.toml",
    "Cargo.lock",
    "Cross.toml",
    "deny.toml",
    "clippy.toml",
    "rust-toolchain.toml",
    "Makefile",
    "Dockerfile",
    ".dockerignore",
    "build.rs",
    "server.json",
    "SECURITY.md",
    "README.md",
    "CHANGELOG.md",
    "typos.toml",
];

/// What a row says of its threat, first word of its last cell.
const STATUSES: [&str; 4] = ["mitigated", "partial", "open", "out of scope"];

fn read(path: &str) -> String {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&file).unwrap_or_else(|error| panic!("{}: {error}", file.display()))
}

/// The document without its fenced blocks: a fence is made of backticks, and
/// what it holds is an illustration, not a pointer.
fn prose(model: &str) -> String {
    let mut fenced = false;
    model
        .lines()
        .filter(|line| {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
                return false;
            }
            !fenced
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every code span of `text`.
fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// A pointer: the file it names, and the item it names in it, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Pointer<'a> {
    file: &'a str,
    item: Option<&'a str>,
}

/// `span` as a pointer, when it names a file of this repository.
fn pointer(span: &str) -> Option<Pointer<'_>> {
    let (file, item) = match span.split_once("::") {
        Some((file, item)) => (file, Some(item)),
        None => (span, None),
    };
    let names_a_file = ROOTS.iter().any(|root| file.starts_with(root)) || TOP_FILES.contains(&file);
    (names_a_file && !file.contains(['*', ' ', '<'])).then_some(Pointer { file, item })
}

fn pointers(text: &str) -> Vec<Pointer<'_>> {
    code_spans(text).into_iter().filter_map(pointer).collect()
}

/// Whether `text` holds `word` between two characters that are not part of
/// an identifier.
fn holds_word(text: &str, word: &str) -> bool {
    let part_of_a_name = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(part_of_a_name) && !after.is_some_and(part_of_a_name)
    })
}

/// Whether `source` holds a test named `test`: a `fn test(` or an
/// `async fn test(` under an attribute that begins `#[test]` or
/// `#[tokio::test`, and under none that ignores it (`#[ignore…]`, or a
/// `#[cfg_attr(…)]` that names `ignore`). What stands over a function is
/// every line above it, up to a blank line or to the end of what precedes
/// (a line that closes a block, opens one or ends a statement); a comment
/// is passed over whatever it ends with, and an attribute written over
/// several lines is read whole.
///
/// It reads lines, not Rust: a test declared any other way (`pub fn`, a
/// generic, `#[rstest]`) is not taken for one, and the lines of a string
/// literal are read like the others.
fn is_a_test(source: &str, test: &str) -> bool {
    let declared = format!("fn {test}(");
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    lines.iter().enumerate().any(|(at, line)| {
        if !line
            .strip_prefix("async ")
            .unwrap_or(line)
            .starts_with(&declared)
        {
            return false;
        }
        let over: Vec<&str> = lines
            .iter()
            .take(at)
            .rev()
            .take_while(|above| {
                above.starts_with("//") || !(above.is_empty() || above.ends_with(['}', '{', ';']))
            })
            .copied()
            .collect();
        // The attributes, each on one line: a line that opens none goes on
        // with the one above it.
        let mut attributes: Vec<String> = Vec::new();
        for above in over.iter().rev().filter(|above| !above.starts_with("//")) {
            match attributes.last_mut() {
                Some(attribute) if !above.starts_with("#[") => {
                    attribute.push(' ');
                    attribute.push_str(above);
                }
                _ => attributes.push((*above).to_owned()),
            }
        }
        let marked = |opening: &str| {
            attributes
                .iter()
                .any(|attribute| attribute.starts_with(opening))
        };
        let ignored = attributes.iter().any(|attribute| {
            attribute.starts_with("#[ignore")
                || (attribute.starts_with("#[cfg_attr(") && holds_word(attribute, "ignore"))
        });
        (marked("#[test]") || marked("#[tokio::test")) && !ignored
    })
}

/// One row of a STRIDE table.
struct Row<'a> {
    id: &'a str,
    stride: &'a str,
    control: &'a str,
    tests: &'a str,
    status: &'a str,
}

/// The rows of the STRIDE tables: the lines that open with a threat id.
fn rows(model: &str) -> Vec<Row<'_>> {
    model
        .lines()
        .filter(|line| line.starts_with("| TM-"))
        .map(|line| {
            let cells: Vec<&str> = line.trim_matches('|').split(" | ").map(str::trim).collect();
            let [id, stride, _threat, control, tests, status] = cells[..] else {
                panic!("a row has six cells, this one has {}: {line}", cells.len());
            };
            Row {
                id,
                stride,
                control,
                tests,
                status,
            }
        })
        .collect()
}

fn status_of<'a>(row: &Row<'a>) -> &'a str {
    STATUSES
        .into_iter()
        .find(|status| row.status.starts_with(status))
        .unwrap_or_else(|| panic!("{}: `{}` opens with no known status", row.id, row.status))
}

/// Every file the document names exists, and every item it names in a file
/// is in that file.
#[test]
fn every_pointer_of_the_threat_model_leads_somewhere() {
    let model = prose(&read(MODEL));
    let named: BTreeSet<Pointer<'_>> = pointers(&model).into_iter().collect();
    assert!(
        named.len() > 50,
        "the model names {} places only",
        named.len()
    );

    let mut lost = Vec::new();
    for Pointer { file, item } in named {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        if !path.exists() {
            lost.push(format!("`{file}` does not exist"));
            continue;
        }
        let Some(item) = item else { continue };
        if !path.is_file() || !holds_word(&read(file), item) {
            lost.push(format!("`{file}` holds no `{item}`"));
        }
    }
    assert!(
        lost.is_empty(),
        "{MODEL} points nowhere:\n{}",
        lost.join("\n")
    );
}

/// A test the document names is a test function of the file it names.
#[test]
fn every_test_the_threat_model_names_is_a_test() {
    let model = prose(&read(MODEL));
    let mut lost = Vec::new();
    let mut named = 0_usize;
    for row in rows(&model) {
        for Pointer { file, item } in pointers(row.tests) {
            named += 1;
            let Some(test) = item else {
                lost.push(format!("{}: `{file}` names a file and no test", row.id));
                continue;
            };
            let source = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file))
                .unwrap_or_default();
            if !is_a_test(&source, test) {
                lost.push(format!("{}: `{file}` has no test `{test}`", row.id));
            }
        }
    }
    assert!(named > 30, "the model names {named} tests only");
    assert!(
        lost.is_empty(),
        "{MODEL} names tests that are not:\n{}",
        lost.join("\n")
    );
}

/// A row says no more than its cells support: its id is its own, its
/// letters are STRIDE letters, a threat called mitigated names the control
/// and a test that pins it, and any other status says what remains.
#[test]
fn a_row_of_the_threat_model_claims_what_its_cells_support() {
    let model = prose(&read(MODEL));
    let rows = rows(&model);
    assert!(rows.len() > 40, "the model has {} rows only", rows.len());

    let mut ids = BTreeSet::new();
    let mut faults = Vec::new();
    for row in &rows {
        if !ids.insert(row.id) {
            faults.push(format!("{}: the id of two rows", row.id));
        }
        let letters: Vec<&str> = row.stride.split(", ").collect();
        if letters
            .iter()
            .any(|letter| !["S", "T", "R", "I", "D", "E"].contains(letter))
        {
            faults.push(format!(
                "{}: `{}` is not made of STRIDE letters",
                row.id, row.stride
            ));
        }
        let status = status_of(row);
        let remains = row.status[status.len()..].trim_start_matches([':', '.', ' ']);
        match status {
            "mitigated" => {
                if pointers(row.control).is_empty() {
                    faults.push(format!("{}: mitigated by no named control", row.id));
                }
                if pointers(row.tests).iter().all(|test| test.item.is_none()) {
                    faults.push(format!("{}: mitigated and pinned by no test", row.id));
                }
            }
            _ if remains.len() < 20 => {
                faults.push(format!(
                    "{}: `{status}` and does not say what remains",
                    row.id
                ));
            }
            _ => {}
        }
    }
    assert!(faults.is_empty(), "{MODEL}:\n{}", faults.join("\n"));
}

/// Every partial or open row is listed where the model sums up what is
/// left to decide, and that list names no other row.
#[test]
fn what_remains_is_listed_once_and_whole() {
    let model = prose(&read(MODEL));
    let (_, remaining) = model
        .split_once("\n## What remains\n")
        .expect("the model has a section `What remains`");
    let remaining = remaining.split("\n## ").next().unwrap_or_default();
    let listed: BTreeSet<&str> = remaining
        .split(|c: char| !(c.is_alphanumeric() || c == '-'))
        .filter(|word| word.starts_with("TM-"))
        .collect();
    let unsettled: BTreeSet<&str> = rows(&model)
        .iter()
        .filter(|row| matches!(status_of(row), "partial" | "open"))
        .map(|row| row.id)
        .collect();
    assert_eq!(listed, unsettled, "`What remains` and the tables disagree");
}

/// The helpers above read what they are meant to read.
#[test]
fn the_guard_reads_pointers_the_way_the_model_writes_them() {
    assert_eq!(
        pointers("see `src/a.rs::run`, `deny.toml` and `tests/*.rs`, not `cargo vet`"),
        [
            Pointer {
                file: "src/a.rs",
                item: Some("run")
            },
            Pointer {
                file: "deny.toml",
                item: None
            },
        ]
    );
    assert_eq!(
        pointers(
            "`plugin/hooks/hooks.json`, `config/config.example.yaml`, `Cross.toml`, \
             `server.json` and `.dockerignore`"
        )
        .len(),
        5
    );

    let source = "\
#[test]
fn runs() {}

fn helps() {}

#[test]
#[ignore = \"needs a host\"]
fn waits() {}

// fn told() {}
#[tokio::test(flavor = \"multi_thread\")]
#[expect(
    clippy::too_many_lines,
    reason = \"one story\"
)]
async fn serves() {}

#[test]
/// A comment may end as a statement does;
// or as a block does: {
fn documented() {}

#[test]
#[cfg_attr(not(feature = \"lab\"), ignore = \"needs the lab\")]
fn waits_for_the_lab() {}

#[test]
#[cfg_attr(
    not(feature = \"lab\"),
    ignore = \"needs the lab\"
)]
fn waits_for_the_lab_at_length() {}

#[test]
#[cfg_attr(feature = \"lab\", expect(dead_code, reason = \"nothing here is ignored\"))]
fn runs_in_the_lab() {}

const TOLD: &str = \"
fn quoted() {}
\";
";
    assert!(is_a_test(source, "runs"));
    assert!(is_a_test(source, "serves"));
    assert!(
        is_a_test(source, "documented"),
        "a comment hides no attribute"
    );
    assert!(is_a_test(source, "runs_in_the_lab"));
    assert!(!is_a_test(source, "run"), "part of a name is no name");
    assert!(!is_a_test(source, "helps"), "a helper is no test");
    assert!(!is_a_test(source, "waits"), "an ignored test pins nothing");
    assert!(
        !is_a_test(source, "waits_for_the_lab"),
        "a test ignored on a condition pins nothing either"
    );
    assert!(
        !is_a_test(source, "waits_for_the_lab_at_length"),
        "however many lines the condition takes"
    );
    assert!(!is_a_test(source, "told"), "a comment is no test");
    assert!(!is_a_test(source, "quoted"), "nothing stands over it");

    assert!(holds_word("fn run(x)", "run"));
    assert!(!holds_word("fn rerun(x)", "run"));
    assert!(!holds_word("fn run_all(x)", "run"));
    assert_eq!(prose("a\n```\n`src/b.rs`\n```\nc"), "a\nc");
}
