//! The window of one page in a list.
//!
//! A client pages through a list with a cursor it sends back, and a cursor
//! is a number it may as well invent. [`page_window`] turns any start, any
//! page size and any length into a range that lies inside the list, and is
//! proved to for every value of the three (the `proofs` module, run by
//! `make kani`).

use std::ops::Range;

/// The items of the page that starts at `start` in a list of `len` items,
/// `size` of them at most, and where the page after it starts.
///
/// A start at or past the end of the list is an empty page with none after
/// it. The start of the next page is `None` on the last one.
#[must_use]
pub fn page_window(start: usize, size: usize, len: usize) -> (Range<usize>, Option<usize>) {
    let end = start.saturating_add(size).min(len);
    let window = if start < len { start..end } else { len..len };
    let next = (end < len).then_some(end);
    (window, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_inside_the_list_is_followed_by_the_next() {
        assert_eq!(page_window(0, 3, 10), (0..3, Some(3)));
        assert_eq!(page_window(3, 3, 10), (3..6, Some(6)));
    }

    #[test]
    fn the_last_page_is_cut_at_the_end_and_followed_by_none() {
        assert_eq!(page_window(9, 3, 10), (9..10, None));
        assert_eq!(page_window(7, 3, 10), (7..10, None));
        assert_eq!(page_window(0, 10, 10), (0..10, None));
        assert_eq!(page_window(0, usize::MAX, 10), (0..10, None));
    }

    #[test]
    fn a_start_at_or_past_the_end_is_an_empty_page_with_none_after_it() {
        assert_eq!(page_window(10, 3, 10), (10..10, None));
        assert_eq!(page_window(11, 3, 10), (10..10, None));
        assert_eq!(page_window(usize::MAX, usize::MAX, 10), (10..10, None));
        assert_eq!(page_window(0, 3, 0), (0..0, None));
    }

    #[test]
    fn a_page_of_no_item_stays_where_it_is() {
        assert_eq!(page_window(4, 0, 10), (4..4, Some(4)));
    }

    #[test]
    fn the_pages_of_a_list_cover_it_once_and_in_order() {
        let list: Vec<u32> = (0..10).collect();
        let mut seen = Vec::new();
        let mut cursor = Some(0);
        while let Some(start) = cursor {
            let (window, next) = page_window(start, 3, list.len());
            seen.extend_from_slice(list.get(window).expect("a window inside the list"));
            cursor = next;
        }
        assert_eq!(seen, list);
    }
}

/// Proofs, for every start, size and length.
#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn the_window_lies_inside_the_list_and_holds_at_most_a_page() {
        let (start, size, len): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
        let (window, _) = page_window(start, size, len);
        assert!(window.start <= window.end && window.end <= len);
        assert!(window.end - window.start <= size);
        if start < len {
            assert!(window.start == start);
        } else {
            assert!(window.start == window.end);
        }
    }

    #[kani::proof]
    fn the_next_page_starts_where_this_one_ends_and_only_inside_the_list() {
        let (start, size, len): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
        let (window, next) = page_window(start, size, len);
        match next {
            Some(after) => {
                assert!(start < len && after == window.end && after < len);
                // A page that holds an item moves forward.
                assert!(size == 0 || after > start);
            }
            None => assert!(start >= len || window.end == len),
        }
    }
}
