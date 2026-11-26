//! Telnet protocol adapter — legacy network equipment
//!
//! Implements remote command execution over Telnet, primarily for
//! legacy network devices (Cisco IOS, Juniper, `MikroTik`, etc.)
//! that do not support SSH.
//!
//! In-house minimal RFC 854 client (no third-party Telnet crate) so the
//! adapter has zero unmaintained transitive dependencies. The negotiation
//! policy is intentionally minimal: refuse every option (reply `DONT` to
//! `WILL`, `WONT` to `DO`), drop subnegotiation blocks. This is sufficient
//! for command-line network gear that only needs raw character mode.
//!
//! Feature-gated behind `telnet`.

use std::time::{Duration, Instant};

use regex::Regex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::config::{HostConfig, LimitsConfig};
use crate::error::{BridgeError, Result};
use crate::kernel::convert::elapsed_ms;
use crate::ssh::CommandOutput;

/// Default Telnet port.
const DEFAULT_TELNET_PORT: u16 = 23;

/// Login-prompt matcher ("login:", "Login:", "Username:"-style endings).
/// Compiled once — the login flow runs on every reconnect.
#[allow(clippy::expect_used)] // static regex literal
static LOGIN_RE: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new("ogin:").expect("static regex"));

/// Password-prompt matcher ("password:", "Password:").
#[allow(clippy::expect_used)] // static regex literal
static PASS_RE: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new("assword:").expect("static regex"));

/// Default prompt regex for network devices.
const DEFAULT_PROMPT: &str = r"[>#$]";

/// Connect / login / exec timeout.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Read buffer size for a single socket read.
const READ_BUF_SIZE: usize = 4096;

// Telnet protocol bytes (RFC 854).
const IAC: u8 = 0xFF;
const DONT: u8 = 0xFE;
const DO: u8 = 0xFD;
const WONT: u8 = 0xFC;
const WILL: u8 = 0xFB;
const SB: u8 = 0xFA;
const SE: u8 = 0xF0;

/// An active Telnet connection to a network device.
pub struct TelnetConnection {
    stream: TcpStream,
    prompt_re: Regex,
    host_name: String,
    failed: bool,
}

impl TelnetConnection {
    /// Establish a Telnet connection and authenticate.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection or authentication fails.
    pub async fn connect(
        host_name: &str,
        host_config: &HostConfig,
        _limits: &LimitsConfig,
    ) -> Result<Self> {
        let port = if host_config.port == 22 {
            DEFAULT_TELNET_PORT
        } else {
            host_config.port
        };

        // The secret itself, borrowed for the one write that needs it. What a
        // `RedactedSecret` prints is `[REDACTED]`, which is no password: a
        // login built from `to_string()` sent those ten characters.
        let crate::config::AuthConfig::Password { password } = &host_config.auth else {
            return Err(BridgeError::Config(format!(
                "Telnet host '{host_name}' requires password authentication"
            )));
        };

        let addr = format!("{}:{port}", host_config.hostname);
        info!(host = %host_name, addr = %addr, "Connecting via Telnet");

        let stream = timeout(IO_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| BridgeError::SshExec {
                reason: format!("Telnet connect timeout to {addr}"),
            })?
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet connection failed: {e}"),
            })?;

        let prompt_re = Regex::new(DEFAULT_PROMPT)
            .map_err(|e| BridgeError::Config(format!("Invalid Telnet prompt regex: {e}")))?;

        let mut conn = Self {
            stream,
            prompt_re,
            host_name: host_name.to_string(),
            failed: false,
        };

        // Login flow: wait for "ogin:" → send user, "assword:" → send pass, prompt → ready.
        conn.read_until(&LOGIN_RE)
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet login prompt not received: {e}"),
            })?;
        conn.write_line(&host_config.user)
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet login send failed: {e}"),
            })?;

        conn.read_until(&PASS_RE)
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet password prompt not received: {e}"),
            })?;
        conn.write_line(password.as_str())
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet password send failed: {e}"),
            })?;

        let prompt_re_clone = conn.prompt_re.clone();
        conn.read_until(&prompt_re_clone)
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet shell prompt not received after auth: {e}"),
            })?;

        info!(host = %host_name, "Telnet authenticated");
        Ok(conn)
    }

    /// Execute a command over the Telnet session.
    ///
    /// # Errors
    ///
    /// Returns an error if the command execution fails.
    pub async fn exec(&mut self, command: &str, _limits: &LimitsConfig) -> Result<CommandOutput> {
        let start = Instant::now();

        debug!(host = %self.host_name, command = %command, "Executing Telnet command");

        crate::domain::use_cases::shell::refuse_terminal_controls("telnet", command)?;

        self.write_line(command)
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet exec write failed: {e}"),
            })?;

        let prompt_re = self.prompt_re.clone();
        let raw = self
            .read_until(&prompt_re)
            .await
            .map_err(|e| BridgeError::SshExec {
                reason: format!("Telnet exec read failed: {e}"),
            })?;

        // Strip the command echo (first line) and the trailing prompt line.
        let stdout = strip_echo_and_prompt(&raw, command);

        let duration_ms = elapsed_ms(start.elapsed());

        // Telnet doesn't have separate stdout/stderr or exit codes.
        Ok(CommandOutput {
            stdout,
            stderr: String::new(),
            exit_code: 0,
            duration_ms,
        })
    }

    /// Mark this connection as failed (won't be reused).
    pub fn mark_failed(&mut self) {
        self.failed = true;
        warn!(host = %self.host_name, "Telnet connection marked as failed");
    }

    /// Send a line terminated by `\r\n`.
    async fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        timeout(IO_TIMEOUT, async {
            self.stream.write_all(line.as_bytes()).await?;
            self.stream.write_all(b"\r\n").await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "telnet write timeout"))?
    }

    /// Read from the socket, processing IAC sequences, until `re` matches the
    /// accumulated data buffer.
    async fn read_until(&mut self, re: &Regex) -> std::io::Result<String> {
        let mut data: Vec<u8> = Vec::with_capacity(READ_BUF_SIZE);
        let mut buf = [0u8; READ_BUF_SIZE];
        let mut iac_replies: Vec<u8> = Vec::new();

        loop {
            let n = timeout(IO_TIMEOUT, self.stream.read(&mut buf))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "telnet read timeout")
                })??;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "telnet peer closed",
                ));
            }

            process_iac(&buf[..n], &mut data, &mut iac_replies);

            if !iac_replies.is_empty() {
                self.stream.write_all(&iac_replies).await?;
                self.stream.flush().await?;
                iac_replies.clear();
            }

            // Use lossy decode for the match check; non-UTF8 device output stays
            // intact in `data` (we re-decode at the end) but regex needs &str.
            let view = String::from_utf8_lossy(&data);
            if re.is_match(&view) {
                return Ok(view.into_owned());
            }
        }
    }
}

/// Walk a chunk of bytes received from the wire, splitting Telnet IAC control
/// sequences from regular data. Negotiation policy: refuse every option.
fn process_iac(chunk: &[u8], data: &mut Vec<u8>, replies: &mut Vec<u8>) {
    let mut i = 0;
    while i < chunk.len() {
        let b = chunk[i];
        if b != IAC {
            data.push(b);
            i += 1;
            continue;
        }
        // IAC found — need at least one more byte for the command.
        if i + 1 >= chunk.len() {
            // Incomplete sequence at end of chunk. For simplicity we drop it;
            // in practice the next read will start fresh and a partial IAC at
            // the chunk boundary is rare on real devices.
            return;
        }
        let cmd = chunk[i + 1];
        match cmd {
            // Escaped 0xFF in the data stream.
            IAC => {
                data.push(IAC);
                i += 2;
            }
            // Three-byte option negotiation: refuse everything.
            WILL => {
                if i + 2 < chunk.len() {
                    replies.extend_from_slice(&[IAC, DONT, chunk[i + 2]]);
                    i += 3;
                } else {
                    return;
                }
            }
            DO => {
                if i + 2 < chunk.len() {
                    replies.extend_from_slice(&[IAC, WONT, chunk[i + 2]]);
                    i += 3;
                } else {
                    return;
                }
            }
            WONT | DONT => {
                // Acknowledge silently (peer is telling us they won't / we shouldn't).
                if i + 2 < chunk.len() {
                    i += 3;
                } else {
                    return;
                }
            }
            // Subnegotiation: skip until IAC SE.
            SB => {
                let mut j = i + 2;
                while j + 1 < chunk.len() {
                    if chunk[j] == IAC && chunk[j + 1] == SE {
                        j += 2;
                        break;
                    }
                    j += 1;
                }
                i = j;
            }
            // Two-byte commands we don't care about (NOP, GA, etc.).
            _ => {
                i += 2;
            }
        }
    }
}

/// Remove the command echo (typically the first line of `raw`) and the
/// trailing prompt line that triggered `read_until` to return.
fn strip_echo_and_prompt(raw: &str, command: &str) -> String {
    let mut lines: Vec<&str> = raw.split('\n').collect();

    // Drop a leading line that contains the echoed command (devices often
    // echo the command back before the response).
    if let Some(first) = lines.first() {
        let first_trim = first.trim_end_matches('\r').trim();
        if first_trim == command.trim() || first_trim.ends_with(command.trim()) {
            lines.remove(0);
        }
    }

    // Drop trailing empty lines first, then the prompt line itself, then any
    // remaining trailing empty lines (devices may pad with blank lines around
    // the prompt).
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    if let Some(last) = lines.last() {
        let trimmed = last.trim_end_matches('\r').trim();
        if trimmed
            .chars()
            .last()
            .is_some_and(|c| matches!(c, '>' | '#' | '$'))
        {
            lines.pop();
        }
    }
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }

    lines
        .iter()
        .map(|l| l.trim_end_matches('\r'))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `exec` refuses a command with a control character before writing a
    /// byte: the device on the other end receives nothing.
    #[tokio::test]
    async fn exec_refuses_a_control_character_before_writing_anything() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).await.expect("connect");
        let (mut device, _) = listener.accept().await.expect("accept");
        let mut conn = TelnetConnection {
            stream: client,
            prompt_re: Regex::new(DEFAULT_PROMPT).expect("prompt regex"),
            host_name: "switch".to_string(),
            failed: false,
        };

        let err = conn
            .exec("show run\u{1b}[2K", &LimitsConfig::default())
            .await
            .expect_err("a control character is refused");
        assert!(matches!(err, BridgeError::CommandDenied { .. }), "{err}");

        drop(conn);
        let mut received = Vec::new();
        device.read_to_end(&mut received).await.expect("read");
        assert!(received.is_empty(), "the device received {received:?}");
    }

    /// A telnet host on the loopback, reached on `port` and logged in to
    /// with `auth`.
    fn host_on(port: u16, auth: crate::config::AuthConfig) -> HostConfig {
        HostConfig {
            hostname: "127.0.0.1".to_string(),
            port,
            user: "admin".to_string(),
            auth,
            description: None,
            host_key_verification: crate::config::HostKeyVerification::default(),
            proxy_jump: None,
            socks_proxy: None,
            sudo_password: None,
            tags: Vec::new(),
            os_type: crate::config::OsType::default(),
            shell: None,
            retry: None,
            protocol: crate::config::Protocol::default(),
            winrm_use_tls: None,
            winrm_accept_invalid_certs: None,
            winrm_operation_timeout_secs: None,
            winrm_max_envelope_size: None,
            ansible: None,
        }
    }

    /// The login sends the password of the configuration, byte for byte.
    ///
    /// A configured password is a `RedactedSecret`, which prints as
    /// `[REDACTED]` wherever it is written. The login was built from what
    /// it prints, so the device was sent those ten characters and no telnet
    /// host with a password of its own could be logged in to.
    #[tokio::test]
    async fn the_login_sends_the_password_of_the_configuration() {
        use tokio::io::AsyncBufReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // A device that asks who is there, then for a password, then shows
        // its prompt, and tells what it was answered.
        let device = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut stream = tokio::io::BufReader::new(stream);
            let (mut user, mut password) = (String::new(), String::new());
            stream.get_mut().write_all(b"login: ").await.expect("ask");
            stream.read_line(&mut user).await.expect("the user");
            stream
                .get_mut()
                .write_all(b"Password: ")
                .await
                .expect("ask");
            stream.read_line(&mut password).await.expect("the password");
            stream
                .get_mut()
                .write_all(b"\r\nswitch> ")
                .await
                .expect("prompt");
            (user, password)
        });

        let host = host_on(
            port,
            crate::config::AuthConfig::Password {
                password: crate::config::RedactedSecret::from("the-word-of-the-switch"),
            },
        );
        let connected = TelnetConnection::connect("switch", &host, &LimitsConfig::default()).await;
        assert!(connected.is_ok(), "{:?}", connected.err());

        let (user, password) = device.await.expect("the device");
        assert_eq!(user, "admin\r\n");
        assert_eq!(password, "the-word-of-the-switch\r\n");
    }

    /// A host with no password has no telnet login: it is refused as a
    /// fault of the configuration, before any connection is opened.
    #[tokio::test]
    async fn a_host_without_a_password_is_refused_before_any_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let host = host_on(port, crate::config::AuthConfig::Agent);

        let refused = TelnetConnection::connect("switch", &host, &LimitsConfig::default()).await;
        assert!(
            matches!(refused, Err(BridgeError::Config(_))),
            "{:?}",
            refused.err()
        );

        let nobody = timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(nobody.is_err(), "the device was connected to");
    }

    #[test]
    fn test_default_telnet_port() {
        assert_eq!(DEFAULT_TELNET_PORT, 23);
    }

    #[test]
    fn test_default_prompt() {
        let re = regex::Regex::new(DEFAULT_PROMPT).unwrap();
        assert!(re.is_match("#"));
        assert!(re.is_match(">"));
        assert!(re.is_match("$"));
    }

    #[test]
    fn test_default_prompt_regex_no_match() {
        let re = regex::Regex::new(DEFAULT_PROMPT).unwrap();
        assert!(!re.is_match("hello"));
        assert!(!re.is_match(""));
    }

    #[test]
    fn test_default_prompt_regex_in_context() {
        let re = regex::Regex::new(DEFAULT_PROMPT).unwrap();
        assert!(re.is_match("Router#"));
        assert!(re.is_match("Switch>"));
        assert!(re.is_match("user@host$"));
    }

    #[test]
    fn test_default_port_value() {
        assert_eq!(DEFAULT_TELNET_PORT, 23);
        const { assert!(DEFAULT_TELNET_PORT < 1024) };
    }

    #[test]
    fn test_port_fallback_from_ssh() {
        let ssh_port: u16 = 22;
        let telnet_port = if ssh_port == 22 {
            DEFAULT_TELNET_PORT
        } else {
            ssh_port
        };
        assert_eq!(telnet_port, 23);
    }

    #[test]
    fn test_port_custom_value() {
        let custom_port: u16 = 2323;
        let telnet_port = if custom_port == 22 {
            DEFAULT_TELNET_PORT
        } else {
            custom_port
        };
        assert_eq!(telnet_port, 2323);
    }

    #[test]
    fn test_addr_format() {
        let hostname = "192.168.1.1";
        let port = DEFAULT_TELNET_PORT;
        let addr = format!("{hostname}:{port}");
        assert_eq!(addr, "192.168.1.1:23");
    }

    #[test]
    fn test_default_prompt_is_valid_regex() {
        let result = regex::Regex::new(DEFAULT_PROMPT);
        assert!(result.is_ok());
    }

    // ── IAC parser tests (new in-house client) ────────────────────────────

    #[test]
    fn test_process_iac_plain_data_passthrough() {
        let mut data = Vec::new();
        let mut replies = Vec::new();
        process_iac(b"hello world", &mut data, &mut replies);
        assert_eq!(data, b"hello world");
        assert_eq!(replies, [] as [u8; 0]);
    }

    #[test]
    fn test_process_iac_escaped_ff() {
        let mut data = Vec::new();
        let mut replies = Vec::new();
        process_iac(&[b'a', IAC, IAC, b'b'], &mut data, &mut replies);
        assert_eq!(data, vec![b'a', 0xFF, b'b']);
        assert_eq!(replies, [] as [u8; 0]);
    }

    #[test]
    fn test_process_iac_will_refused_with_dont() {
        let mut data = Vec::new();
        let mut replies = Vec::new();
        // IAC WILL ECHO (0x01)
        process_iac(&[IAC, WILL, 0x01, b'x'], &mut data, &mut replies);
        assert_eq!(data, b"x");
        assert_eq!(replies, vec![IAC, DONT, 0x01]);
    }

    #[test]
    fn test_process_iac_do_refused_with_wont() {
        let mut data = Vec::new();
        let mut replies = Vec::new();
        // IAC DO SGA (0x03)
        process_iac(&[IAC, DO, 0x03], &mut data, &mut replies);
        assert_eq!(data, [] as [u8; 0]);
        assert_eq!(replies, vec![IAC, WONT, 0x03]);
    }

    #[test]
    fn test_process_iac_dont_and_wont_silent() {
        let mut data = Vec::new();
        let mut replies = Vec::new();
        process_iac(&[IAC, DONT, 0x01, IAC, WONT, 0x02], &mut data, &mut replies);
        assert_eq!(data, [] as [u8; 0]);
        assert_eq!(replies, [] as [u8; 0]);
    }

    #[test]
    fn test_process_iac_subnegotiation_skipped() {
        let mut data = Vec::new();
        let mut replies = Vec::new();
        // IAC SB <opt> <data> IAC SE then "ok"
        process_iac(
            &[
                IAC, SB, 0x18, 0x00, b'X', b'T', b'E', b'R', b'M', IAC, SE, b'o', b'k',
            ],
            &mut data,
            &mut replies,
        );
        assert_eq!(data, b"ok");
        assert_eq!(replies, [] as [u8; 0]);
    }

    /// The walk, held to what it has always answered: every chunk of at most
    /// five bytes over the bytes it tells apart (a data byte, `IAC`, the
    /// four negotiation commands, `SB`, `SE`, and `NOP` for the two-byte
    /// commands), each walked alone, and one digest of every chunk with the
    /// data and the replies it gave. The digest was computed on the walk as
    /// it was written with indices, before it was rewritten without: a
    /// rewrite that answers one of these 66 430 chunks otherwise changes it.
    ///
    /// Among them, and kept: a subnegotiation that is not closed by `IAC SE`
    /// is skipped up to the last byte of the chunk, which is then read as
    /// data (or dropped, when it is `IAC`).
    #[test]
    fn process_iac_answers_every_short_chunk_as_it_always_has() {
        const NOP: u8 = 0xF1;
        const ALPHABET: [u8; 9] = [b'A', IAC, WILL, DO, DONT, WONT, SB, SE, NOP];
        const LONGEST: usize = 5;
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

        fn digest(mut hash: u64, part: &[u8]) -> u64 {
            let length = u8::try_from(part.len()).expect("a part of a few bytes");
            for byte in std::iter::once(&length).chain(part) {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(FNV_PRIME);
            }
            hash
        }

        let mut hash = FNV_OFFSET;
        let mut walked = 0_u32;
        for length in 0..=LONGEST {
            // Every chunk of this length, counted as an odometer over the
            // alphabet.
            let mut digits = [0_usize; LONGEST];
            loop {
                let chunk: Vec<u8> = digits[..length].iter().map(|&d| ALPHABET[d]).collect();
                let (mut data, mut replies) = (Vec::new(), Vec::new());
                process_iac(&chunk, &mut data, &mut replies);
                for part in [&chunk, &data, &replies] {
                    hash = digest(hash, part);
                }
                walked += 1;

                let Some(turned) = digits[..length]
                    .iter()
                    .rposition(|&d| d + 1 < ALPHABET.len())
                else {
                    break;
                };
                digits[turned] += 1;
                digits[turned + 1..length].fill(0);
            }
        }

        assert_eq!(walked, 66_430, "1 + 9 + 9^2 + 9^3 + 9^4 + 9^5 chunks");
        assert_eq!(hash, 0x37c6_3f9f_2fbf_952f, "{hash:#018x}");
    }

    #[test]
    fn test_strip_echo_and_prompt_basic() {
        let raw = "show version\r\nIOS v15.2\r\n\r\nRouter#";
        let out = strip_echo_and_prompt(raw, "show version");
        assert_eq!(out, "IOS v15.2");
    }

    #[test]
    fn test_strip_echo_and_prompt_no_echo() {
        let raw = "line1\r\nline2\r\nRouter>";
        let out = strip_echo_and_prompt(raw, "show version");
        assert_eq!(out, "line1\nline2");
    }
}
