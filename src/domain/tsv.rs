//! Tab-separated rows, written the way jq's `@tsv` writes them.
//!
//! A cell holds a tab, a line feed, a carriage return or a backslash as the
//! two characters `\t`, `\n`, `\r` or `\\`, and every other character as it
//! is. A row of N cells is therefore one line with N - 1 tabs, whatever its
//! cells hold: a value read from a remote host or from a file cannot add a
//! column or a row to the table a client reads.

use std::borrow::Cow;

/// A cell as jq's `@tsv` writes it: a tab, a line feed, a carriage return and
/// a backslash become `\t`, `\n`, `\r` and `\\`; every other character is
/// kept.
#[must_use]
pub fn escape_cell(cell: &str) -> Cow<'_, str> {
    if !cell.contains(['\t', '\n', '\r', '\\']) {
        return Cow::Borrowed(cell);
    }
    let mut escaped = String::with_capacity(cell.len().saturating_add(8));
    for c in cell.chars() {
        match c {
            '\t' => escaped.push_str("\\t"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\\' => escaped.push_str("\\\\"),
            other => escaped.push(other),
        }
    }
    Cow::Owned(escaped)
}

/// One row: each cell escaped by [`escape_cell`], the cells joined by a tab.
/// The row holds no line break, and one tab fewer than it has cells.
#[must_use]
pub fn row<I>(cells: I) -> String
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut line = String::new();
    for (index, cell) in cells.into_iter().enumerate() {
        if index > 0 {
            line.push('\t');
        }
        line.push_str(&escape_cell(cell.as_ref()));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Read a row back: split it on its tabs, then undo the four escapes; a
    /// raw line break or an unknown escape reads as nothing. Written apart
    /// from `escape_cell`, so that the round trip checks the writer.
    fn read_row(line: &str) -> Option<Vec<String>> {
        line.split('\t')
            .map(|cell| {
                let mut read = String::new();
                let mut chars = cell.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => read.push(match chars.next()? {
                            't' => '\t',
                            'n' => '\n',
                            'r' => '\r',
                            '\\' => '\\',
                            _ => return None,
                        }),
                        '\n' | '\r' => return None,
                        other => read.push(other),
                    }
                }
                Some(read)
            })
            .collect()
    }

    #[test]
    fn the_four_characters_of_jq_are_written_as_escapes() {
        for (cell, written) in [
            ("a\tb", "a\\tb"),
            ("a\nb", "a\\nb"),
            ("a\rb", "a\\rb"),
            ("a\\b", "a\\\\b"),
            ("\r\n", "\\r\\n"),
            ("\\t", "\\\\t"),
        ] {
            assert_eq!(escape_cell(cell), written, "{cell:?}");
        }
    }

    /// jq escapes these four and no other: the other control characters,
    /// U+0085 and the Unicode line separators are kept, as jq keeps them.
    #[test]
    fn every_other_character_is_kept_as_jq_keeps_it() {
        for cell in [
            "web01",
            "",
            "\u{1}\u{b}\u{c}\u{1c}",
            "\u{85}\u{2028}\u{2029}",
            "é 日本 🦀",
            "C:/x y",
        ] {
            assert!(
                matches!(escape_cell(cell), Cow::Borrowed(kept) if kept == cell),
                "{cell:?}"
            );
        }
    }

    #[test]
    fn a_row_is_its_cells_joined_by_a_tab() {
        assert_eq!(row(Vec::<String>::new()), "");
        assert_eq!(row([""]), "");
        assert_eq!(row(["", ""]), "\t");
        assert_eq!(row(["a", "b\tc"]), "a\tb\\tc");
    }

    proptest! {
        /// Whatever its cells hold, a row is one line with one tab fewer
        /// than it has cells, and it reads back as those cells; a cell that
        /// holds a backslash then a `t` reads back as those two characters.
        #[test]
        fn a_row_reads_back_as_its_cells(
            cells in proptest::collection::vec("[a-z\t\n\r\\\\]{0,6}", 1..6)
        ) {
            let line = row(&cells);
            prop_assert!(!line.contains(['\n', '\r']));
            prop_assert_eq!(line.matches('\t').count(), cells.len() - 1);
            prop_assert_eq!(read_row(&line), Some(cells));
        }
    }
}
