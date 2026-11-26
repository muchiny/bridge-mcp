//! Pure functions that are proved, not only tested.
//!
//! What lives here takes values and returns values: no I/O, no clock, no
//! global state, and no name from outside the standard library, not even
//! from this crate. That is what lets a model checker read a file of this
//! module alone and decide, for every input, that a function does not panic
//! and does what its documentation says.
//!
//! Each file holds its functions, their tests, and a `proofs` module of
//! `#[kani::proof]` harnesses compiled only under `cfg(kani)`. `make kani`
//! runs Kani on each file; a file without a harness fails it, and
//! `tests/architecture_rules.rs` holds the two rules above.

pub mod convert;
