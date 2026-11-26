//! The sequences of a Telnet byte stream, taken one at a time.
//!
//! A Telnet peer mixes commands into its data, each opened by the byte `IAC`
//! (RFC 854). These bytes come off the network, from a device that nothing
//! has authenticated yet. [`split_sequence`] takes the first sequence off a
//! chunk by the shape of the chunk alone: it holds no index and does no
//! arithmetic, so there is no position to get wrong. For every chunk of
//! seven bytes or fewer it is proved to hand back an end of the chunk that
//! is shorter than the chunk, and to name each sequence as the bytes at the
//! front say (the `proofs` module, run by `make kani`). The bound is the
//! prover's: no pattern reads past the third byte, and a subnegotiation is
//! walked one byte a turn, so a longer chunk meets no other case. A walk
//! over [`split_sequence`] therefore ends, and reads nothing outside what it
//! was given.

/// "Interpret as command": opens every Telnet command, and stands for the
/// data byte `0xFF` when it is doubled.
pub const IAC: u8 = 0xFF;
/// The sender asks the receiver to stop using an option, or refuses that it
/// starts.
pub const DONT: u8 = 0xFE;
/// The sender asks the receiver to use an option.
pub const DO: u8 = 0xFD;
/// The sender refuses to use an option, or says it stops.
pub const WONT: u8 = 0xFC;
/// The sender offers to use an option.
pub const WILL: u8 = 0xFB;
/// Opens a subnegotiation, which `IAC SE` closes.
pub const SB: u8 = 0xFA;
/// Closes a subnegotiation.
pub const SE: u8 = 0xF0;

/// What the first sequence of a chunk is to a client that refuses every
/// option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sequence {
    /// A byte of data: a plain byte, or the `0xFF` that `IAC IAC` stands for.
    Data(u8),
    /// An option the peer offers (`WILL`) or asks for (`DO`), with the three
    /// bytes that refuse it (`IAC DONT option`, `IAC WONT option`).
    Refusal([u8; 3]),
    /// A command that calls for no answer: a `WONT` or a `DONT`, a
    /// subnegotiation, a two-byte command.
    Skipped,
}

/// The first sequence of `chunk`, and what follows it.
///
/// `None` at the end of the chunk, and where the chunk ends inside a
/// command: an `IAC` alone, or a negotiation without its option. What is
/// left there is dropped, as the bytes of a command cut by the end of a
/// read always were.
///
/// A subnegotiation that `IAC SE` does not close within the chunk is
/// skipped up to its last byte, which is left to be read as what it is.
#[must_use]
pub fn split_sequence(chunk: &[u8]) -> Option<(Sequence, &[u8])> {
    match chunk {
        [] | [IAC] | [IAC, WILL | DO | WONT | DONT] => None,
        [IAC, IAC, rest @ ..] => Some((Sequence::Data(IAC), rest)),
        [IAC, WILL, option, rest @ ..] => Some((Sequence::Refusal([IAC, DONT, *option]), rest)),
        [IAC, DO, option, rest @ ..] => Some((Sequence::Refusal([IAC, WONT, *option]), rest)),
        [IAC, SB, body @ ..] => Some((Sequence::Skipped, after_subnegotiation(body))),
        // A refusal takes its option with it; any other command is two bytes.
        [IAC, WONT | DONT, _, rest @ ..] | [IAC, _, rest @ ..] => Some((Sequence::Skipped, rest)),
        [byte, rest @ ..] => Some((Sequence::Data(*byte), rest)),
    }
}

/// What follows the subnegotiation whose body `body` opens: the bytes after
/// the first `IAC SE`. Without one, the last byte of `body` (nothing, when
/// `body` is empty).
fn after_subnegotiation(mut body: &[u8]) -> &[u8] {
    loop {
        match body {
            [IAC, SE, rest @ ..] => return rest,
            [_, rest @ ..] if !rest.is_empty() => body = rest,
            _ => return body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every sequence of `chunk`, as a walk over [`split_sequence`] meets
    /// them.
    fn sequences(mut chunk: &[u8]) -> Vec<Sequence> {
        let mut met = Vec::new();
        while let Some((sequence, rest)) = split_sequence(chunk) {
            met.push(sequence);
            chunk = rest;
        }
        met
    }

    #[test]
    fn a_plain_byte_is_data_and_a_doubled_iac_is_the_byte_0xff() {
        assert_eq!(
            split_sequence(b"ab"),
            Some((Sequence::Data(b'a'), &b"b"[..]))
        );
        assert_eq!(
            split_sequence(&[IAC, IAC, b'x']),
            Some((Sequence::Data(0xFF), &b"x"[..]))
        );
        assert_eq!(
            sequences(&[b'a', IAC, IAC, b'b']),
            [
                Sequence::Data(b'a'),
                Sequence::Data(IAC),
                Sequence::Data(b'b')
            ]
        );
    }

    #[test]
    fn an_offer_is_refused_with_dont_and_a_request_with_wont() {
        assert_eq!(
            split_sequence(&[IAC, WILL, 0x01, b'x']),
            Some((Sequence::Refusal([IAC, DONT, 0x01]), &b"x"[..]))
        );
        assert_eq!(
            split_sequence(&[IAC, DO, 0x03]),
            Some((Sequence::Refusal([IAC, WONT, 0x03]), &[][..]))
        );
        // The option may be any byte, `IAC` included: it is not read as a
        // command.
        assert_eq!(
            split_sequence(&[IAC, WILL, IAC]),
            Some((Sequence::Refusal([IAC, DONT, IAC]), &[][..]))
        );
    }

    #[test]
    fn what_calls_for_no_answer_is_skipped_whole() {
        for refusal in [WONT, DONT] {
            assert_eq!(
                split_sequence(&[IAC, refusal, 0x01, b'x']),
                Some((Sequence::Skipped, &b"x"[..]))
            );
        }
        // A two-byte command (NOP here), and `SE` met outside a
        // subnegotiation.
        for command in [0xF1, SE] {
            assert_eq!(
                split_sequence(&[IAC, command, b'x']),
                Some((Sequence::Skipped, &b"x"[..]))
            );
        }
    }

    #[test]
    fn a_chunk_that_ends_inside_a_command_gives_nothing_more() {
        assert_eq!(split_sequence(&[]), None);
        assert_eq!(split_sequence(&[IAC]), None);
        for negotiation in [WILL, DO, WONT, DONT] {
            assert_eq!(split_sequence(&[IAC, negotiation]), None);
        }
        assert_eq!(sequences(&[b'a', IAC, WILL]), [Sequence::Data(b'a')]);
    }

    #[test]
    fn a_subnegotiation_is_skipped_to_the_iac_se_that_closes_it() {
        assert_eq!(
            split_sequence(&[IAC, SB, 0x18, 0x00, b'X', IAC, SE, b'o', b'k']),
            Some((Sequence::Skipped, &b"ok"[..]))
        );
        // The first `IAC SE` closes it, whatever precedes: here `IAC IAC SE`.
        assert_eq!(
            split_sequence(&[IAC, SB, IAC, IAC, SE, b'k']),
            Some((Sequence::Skipped, &b"k"[..]))
        );
        assert_eq!(
            split_sequence(&[IAC, SB]),
            Some((Sequence::Skipped, &[][..]))
        );
        assert_eq!(
            split_sequence(&[IAC, SB, IAC, SE]),
            Some((Sequence::Skipped, &[][..]))
        );
    }

    /// As the walk always did: without its `IAC SE`, a subnegotiation runs to
    /// the last byte of the chunk, and that byte is read as what it is.
    #[test]
    fn a_subnegotiation_that_is_not_closed_leaves_the_last_byte_of_the_chunk() {
        assert_eq!(
            split_sequence(&[IAC, SB, 0x18, b'a', b'b']),
            Some((Sequence::Skipped, &b"b"[..]))
        );
        assert_eq!(
            sequences(&[IAC, SB, 0x18, b'a', b'b']),
            [Sequence::Skipped, Sequence::Data(b'b')]
        );
        assert_eq!(sequences(&[IAC, SB, 0x18, IAC]), [Sequence::Skipped]);
        assert_eq!(
            split_sequence(&[IAC, SB, 0x18]),
            Some((Sequence::Skipped, &[0x18][..]))
        );
    }
}

/// Proofs, for every chunk of at most [`proofs::LONGEST`] bytes: a sequence
/// is taken off the front of the chunk and leaves less than it found, each
/// kind of sequence is what the bytes at the front say, and each takes the
/// bytes of its command and no other.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Long enough for every shape: a negotiation is three bytes, and a
    /// subnegotiation of this length holds a body, an `IAC SE` and what
    /// follows it.
    const LONGEST: usize = 7;

    /// Any chunk of at most `LONGEST` bytes, as a prefix of `bytes`.
    fn any_chunk(bytes: &[u8; LONGEST]) -> &[u8] {
        let length: usize = kani::any();
        kani::assume(length <= LONGEST);
        &bytes[..length]
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn what_is_left_is_a_shorter_end_of_the_chunk() {
        let bytes: [u8; LONGEST] = kani::any();
        let chunk = any_chunk(&bytes);
        if let Some((_, rest)) = split_sequence(chunk) {
            assert!(rest.len() < chunk.len());
            let taken = chunk.len() - rest.len();
            assert!(core::ptr::eq(rest, &chunk[taken..]));
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn nothing_is_taken_only_at_the_end_or_inside_a_command() {
        let bytes: [u8; LONGEST] = kani::any();
        let chunk = any_chunk(&bytes);
        let cut_short = match chunk.len() {
            0 => true,
            1 => chunk[0] == IAC,
            2 => chunk[0] == IAC && matches!(chunk[1], WILL | DO | WONT | DONT),
            _ => false,
        };
        assert!(split_sequence(chunk).is_none() == cut_short);
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn data_is_the_byte_at_the_front_or_an_escaped_iac() {
        let bytes: [u8; LONGEST] = kani::any();
        let chunk = any_chunk(&bytes);
        if let Some((Sequence::Data(byte), rest)) = split_sequence(chunk) {
            if chunk[0] == IAC {
                assert!(chunk[1] == IAC && byte == IAC);
                assert!(rest.len() == chunk.len() - 2);
            } else {
                assert!(byte == chunk[0]);
                assert!(rest.len() == chunk.len() - 1);
            }
        }
        if !chunk.is_empty() && chunk[0] != IAC {
            assert!(matches!(
                split_sequence(chunk),
                Some((Sequence::Data(_), _))
            ));
        }
        if chunk.len() >= 2 && chunk[0] == IAC && chunk[1] == IAC {
            assert!(matches!(
                split_sequence(chunk),
                Some((Sequence::Data(IAC), _))
            ));
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn a_refusal_answers_the_negotiation_at_the_front_with_its_own_option() {
        let bytes: [u8; LONGEST] = kani::any();
        let chunk = any_chunk(&bytes);
        if let Some((Sequence::Refusal(reply), rest)) = split_sequence(chunk) {
            assert!(chunk.len() >= 3 && rest.len() == chunk.len() - 3);
            assert!(chunk[0] == IAC);
            assert!(reply[0] == IAC && reply[2] == chunk[2]);
            assert!((chunk[1] == WILL && reply[1] == DONT) || (chunk[1] == DO && reply[1] == WONT));
        }
        if chunk.len() >= 3 && chunk[0] == IAC && (chunk[1] == WILL || chunk[1] == DO) {
            assert!(matches!(
                split_sequence(chunk),
                Some((Sequence::Refusal(_), _))
            ));
        }
    }

    /// What is skipped is a command, with the bytes that are its own: three
    /// for a `WONT` or a `DONT`, two for a command without an option, and a
    /// subnegotiation up to the first `IAC SE` of its body. One that is not
    /// closed leaves the last byte of the chunk.
    #[kani::proof]
    #[kani::unwind(9)]
    fn what_is_skipped_is_one_command_and_no_more() {
        let bytes: [u8; LONGEST] = kani::any();
        let chunk = any_chunk(&bytes);
        if let Some((Sequence::Skipped, rest)) = split_sequence(chunk) {
            assert!(chunk.len() >= 2 && chunk[0] == IAC);
            let taken = chunk.len() - rest.len();
            match chunk[1] {
                WONT | DONT => assert!(taken == 3),
                SB => {
                    let body = &chunk[2..];
                    let mut closed_at = None;
                    let mut at = 0;
                    while at + 1 < body.len() {
                        if closed_at.is_none() && body[at] == IAC && body[at + 1] == SE {
                            closed_at = Some(at);
                        }
                        at += 1;
                    }
                    match closed_at {
                        Some(at) => assert!(rest.len() == body.len() - at - 2),
                        None => assert!(rest.len() == body.len().min(1)),
                    }
                }
                command => {
                    assert!(command != IAC && command != WILL && command != DO);
                    assert!(taken == 2);
                }
            }
        }
        if chunk.len() >= 2 && chunk[0] == IAC && chunk[1] == SB {
            assert!(matches!(
                split_sequence(chunk),
                Some((Sequence::Skipped, _))
            ));
        }
    }
}
