//! Opt-in non-POSIX virtual PTY (`parru:terminal/pty@0.2.0`) for Parru (`#![forbid(unsafe_code)]`).
//!
//! Disabled by default (`VirtualPtyPolicy::disabled()`): every TTY query returns
//! `ENOTTY` / `PolicyDenied` with zero access to host `/dev/tty` or `/dev/ptmx`.
//! When explicitly enabled per session, provides a deterministic in-memory
//! 7-field `termios` model, `TIOCGWINSZ`/`SIGWINCH` tracking, bounded I/O queues,
//! and automatic `secretspec 0.22` [`Redactor`] scrubbing on output.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::secrets::Redactor;

pub const ERR_ENOTTY: i32 = 25;

/// Policy governing whether a session exposes a virtual PTY.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VirtualPtyPolicy {
    pub enabled: bool,
    pub max_buffer_bytes: usize,
}

impl VirtualPtyPolicy {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            max_buffer_bytes: 0,
        }
    }

    pub const fn enabled() -> Self {
        Self {
            enabled: true,
            max_buffer_bytes: 1024 * 1024,
        }
    }
}

/// 7-field minimal canonical/raw `termios` model (zero POSIX bitmask leakage).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualTermios {
    pub icanon: bool,
    pub echo: bool,
    pub isig: bool,
    pub icrnl: bool,
    pub opost: bool,
    pub vmin: u8,
    pub vtime: u8,
}

impl Default for VirtualTermios {
    fn default() -> Self {
        Self {
            icanon: true,
            echo: true,
            isig: true,
            icrnl: true,
            opost: true,
            vmin: 1,
            vtime: 0,
        }
    }
}

/// Virtual terminal dimensions (`TIOCGWINSZ` / `SIGWINCH`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualWinsize {
    pub rows: u16,
    pub cols: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

impl Default for VirtualWinsize {
    fn default() -> Self {
        Self {
            rows: 24,
            cols: 80,
            xpixel: 0,
            ypixel: 0,
        }
    }
}

/// Errors emitted by [`VirtualPty`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VirtualPtyError {
    Disabled { errno: i32 },
    InvalidConfig(String),
    BufferFull { limit_bytes: usize },
}

/// Deterministic in-memory opt-in virtual PTY with secret redaction.
pub struct VirtualPty {
    policy: VirtualPtyPolicy,
    termios: VirtualTermios,
    winsize: VirtualWinsize,
    sigwinch_pending: bool,
    input_queue: VecDeque<u8>,
    output_queue: VecDeque<u8>,
    redactor: Arc<Redactor>,
}

impl VirtualPty {
    pub fn new(policy: VirtualPtyPolicy, redactor: Arc<Redactor>) -> Self {
        Self {
            policy,
            termios: VirtualTermios::default(),
            winsize: VirtualWinsize::default(),
            sigwinch_pending: false,
            input_queue: VecDeque::new(),
            output_queue: VecDeque::new(),
            redactor,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.policy.enabled
    }

    pub fn isatty(&self) -> bool {
        self.policy.enabled
    }

    fn ensure_enabled(&self) -> Result<(), VirtualPtyError> {
        if !self.policy.enabled {
            return Err(VirtualPtyError::Disabled { errno: ERR_ENOTTY });
        }
        Ok(())
    }

    pub fn get_termios(&self) -> Result<VirtualTermios, VirtualPtyError> {
        self.ensure_enabled()?;
        Ok(self.termios)
    }

    pub fn set_termios(&mut self, cfg: VirtualTermios) -> Result<(), VirtualPtyError> {
        self.ensure_enabled()?;
        self.termios = cfg;
        Ok(())
    }

    pub fn get_winsize(&self) -> Result<VirtualWinsize, VirtualPtyError> {
        self.ensure_enabled()?;
        Ok(self.winsize)
    }

    pub fn resize(&mut self, ws: VirtualWinsize) -> Result<(), VirtualPtyError> {
        self.ensure_enabled()?;
        if ws.rows == 0 || ws.cols == 0 {
            return Err(VirtualPtyError::InvalidConfig(
                "winsize rows and cols must be > 0".to_owned(),
            ));
        }
        if ws != self.winsize {
            self.winsize = ws;
            self.sigwinch_pending = true;
        }
        Ok(())
    }

    pub fn take_sigwinch(&mut self) -> bool {
        if !self.policy.enabled {
            return false;
        }
        std::mem::replace(&mut self.sigwinch_pending, false)
    }

    /// Push host/user keystrokes into the virtual PTY input buffer.
    pub fn write_input(&mut self, data: &[u8]) -> Result<usize, VirtualPtyError> {
        self.ensure_enabled()?;
        let cap = self.policy.max_buffer_bytes;
        if self.input_queue.len().saturating_add(data.len()) > cap {
            return Err(VirtualPtyError::BufferFull { limit_bytes: cap });
        }
        let mut echoed = Vec::new();
        for &b in data {
            let mapped = if self.termios.icrnl && b == b'\r' {
                b'\n'
            } else {
                b
            };
            self.input_queue.push_back(mapped);
            if self.termios.echo {
                if self.termios.opost && mapped == b'\n' {
                    echoed.push(b'\r');
                }
                echoed.push(mapped);
            }
        }
        if !echoed.is_empty() {
            let _ = self.write_guest_output(&echoed);
        }
        Ok(data.len())
    }

    /// Drain guest input bytes from the virtual PTY.
    pub fn read_input(&mut self, max_bytes: usize) -> Result<Vec<u8>, VirtualPtyError> {
        self.ensure_enabled()?;
        let n = max_bytes.min(self.input_queue.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(b) = self.input_queue.pop_front() {
                out.push(b);
            }
        }
        Ok(out)
    }

    /// Append guest terminal output, scrubbing secrets through [`Redactor`] before enqueueing.
    pub fn write_guest_output(&mut self, data: &[u8]) -> Result<usize, VirtualPtyError> {
        self.ensure_enabled()?;
        let scrubbed = self.redactor.redact_bytes(data);
        let cap = self.policy.max_buffer_bytes;
        if self.output_queue.len().saturating_add(scrubbed.len()) > cap {
            return Err(VirtualPtyError::BufferFull { limit_bytes: cap });
        }
        for b in scrubbed {
            self.output_queue.push_back(b);
        }
        Ok(data.len())
    }

    /// Read redacted PTY output bytes on the host/UI side.
    pub fn read_output(&mut self, max_bytes: usize) -> Result<Vec<u8>, VirtualPtyError> {
        self.ensure_enabled()?;
        let n = max_bytes.min(self.output_queue.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(b) = self.output_queue.pop_front() {
                out.push(b);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::{SecretPolicy, SecretPolicyEntry, SecretValue, SecretVault};

    #[test]
    fn disabled_pty_returns_enotty() {
        let vault = SecretVault::empty("default").expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::disabled(), vault.redactor());
        assert!(!pty.isatty());
        assert_eq!(
            pty.get_termios(),
            Err(VirtualPtyError::Disabled { errno: ERR_ENOTTY })
        );
        assert_eq!(
            pty.get_winsize(),
            Err(VirtualPtyError::Disabled { errno: ERR_ENOTTY })
        );
        assert_eq!(
            pty.write_input(b"hi"),
            Err(VirtualPtyError::Disabled { errno: ERR_ENOTTY })
        );
        assert!(!pty.take_sigwinch());
    }

    #[test]
    fn enabled_pty_termios_sigwinch_and_redaction() {
        let secret = "sk-pty-super-secret-9988";
        let policy = SecretPolicy::new("default")
            .expect("policy")
            .add_entry(SecretPolicyEntry::new("API_KEY").expect("entry"))
            .expect("add entry");
        let mut resolved = std::collections::BTreeMap::new();
        resolved.insert("API_KEY".to_owned(), SecretValue::from_utf8(secret));
        let vault =
            SecretVault::from_resolved_pairs("default", &policy, resolved, None).expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::enabled(), vault.redactor());
        assert!(pty.isatty());
        assert!(
            pty.resize(VirtualWinsize {
                rows: 40,
                cols: 120,
                xpixel: 0,
                ypixel: 0
            })
            .is_ok()
        );
        assert!(pty.take_sigwinch());
        assert!(!pty.take_sigwinch());
        assert_eq!(pty.write_input(b"ls\r").expect("input"), 3);
        assert_eq!(pty.read_input(16).expect("read_in"), b"ls\n");
        let _ = pty.read_output(64).expect("drain echo");
        assert_eq!(
            pty.write_guest_output(format!("tok={secret}\n").as_bytes())
                .expect("out"),
            format!("tok={secret}\n").len()
        );
        let out = String::from_utf8(pty.read_output(256).expect("read_out")).expect("utf8");
        assert!(!out.contains(secret));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn disabled_pty_all_operations_fail_closed_with_enotty() {
        let vault = SecretVault::empty("default").expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::disabled(), vault.redactor());
        let expected = VirtualPtyError::Disabled { errno: ERR_ENOTTY };
        assert!(!pty.is_enabled());
        assert!(!pty.isatty());
        assert_eq!(pty.get_termios(), Err(expected.clone()));
        assert_eq!(
            pty.set_termios(VirtualTermios::default()),
            Err(expected.clone())
        );
        assert_eq!(pty.get_winsize(), Err(expected.clone()));
        assert_eq!(pty.resize(VirtualWinsize::default()), Err(expected.clone()));
        assert!(!pty.take_sigwinch());
        assert_eq!(pty.write_input(b"abc"), Err(expected.clone()));
        assert_eq!(pty.read_input(16), Err(expected.clone()));
        assert_eq!(pty.write_guest_output(b"xyz"), Err(expected.clone()));
        assert_eq!(pty.read_output(16), Err(expected));
    }

    #[test]
    fn termios_defaults_and_raw_mode_no_echo_no_icrnl() {
        let vault = SecretVault::empty("default").expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::enabled(), vault.redactor());
        assert!(pty.is_enabled());
        assert_eq!(pty.get_termios().unwrap(), VirtualTermios::default());

        let raw = VirtualTermios {
            icanon: false,
            echo: false,
            isig: false,
            icrnl: false,
            opost: false,
            vmin: 0,
            vtime: 5,
        };
        pty.set_termios(raw).expect("set raw termios");
        assert_eq!(pty.get_termios().unwrap(), raw);

        assert_eq!(pty.write_input(b"a\rb\n").expect("write raw"), 4);
        assert_eq!(pty.read_input(16).expect("read raw"), b"a\rb\n");
        // Echo is disabled so output queue remains empty.
        assert!(pty.read_output(16).expect("no echo").is_empty());
    }

    #[test]
    fn termios_echo_with_and_without_opost_translation() {
        let vault = SecretVault::empty("default").expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::enabled(), vault.redactor());

        // Default: icrnl=true, echo=true, opost=true -> '\r' becomes '\n' in input and "\r\n" in echo.
        pty.write_input(b"ok\r").expect("write cr");
        assert_eq!(pty.read_input(16).expect("read in"), b"ok\n");
        assert_eq!(pty.read_output(16).expect("read echo"), b"ok\r\n");

        // Disable opost while keeping echo & icrnl: '\r' becomes '\n' in input and bare '\n' in echo.
        let mut cfg = pty.get_termios().unwrap();
        cfg.opost = false;
        pty.set_termios(cfg).expect("set termios");
        pty.write_input(b"hi\r").expect("write cr no opost");
        assert_eq!(pty.read_input(16).expect("read in"), b"hi\n");
        assert_eq!(pty.read_output(16).expect("read echo"), b"hi\n");
    }

    #[test]
    fn winsize_validation_and_sigwinch_idempotence() {
        let vault = SecretVault::empty("default").expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::enabled(), vault.redactor());
        let initial = VirtualWinsize::default();
        assert_eq!(pty.get_winsize().unwrap(), initial);
        assert!(!pty.take_sigwinch());

        // Zero rows or zero cols rejected without changing state or raising SIGWINCH.
        assert!(matches!(
            pty.resize(VirtualWinsize {
                rows: 0,
                cols: 80,
                xpixel: 0,
                ypixel: 0
            }),
            Err(VirtualPtyError::InvalidConfig(_))
        ));
        assert!(matches!(
            pty.resize(VirtualWinsize {
                rows: 24,
                cols: 0,
                xpixel: 0,
                ypixel: 0
            }),
            Err(VirtualPtyError::InvalidConfig(_))
        ));
        assert_eq!(pty.get_winsize().unwrap(), initial);
        assert!(!pty.take_sigwinch());

        // Resizing to identical dimensions is a no-op (no SIGWINCH).
        pty.resize(initial).expect("same winsize");
        assert!(!pty.take_sigwinch());

        // Changing pixel dimensions triggers SIGWINCH once.
        let updated = VirtualWinsize {
            rows: 24,
            cols: 80,
            xpixel: 640,
            ypixel: 480,
        };
        pty.resize(updated).expect("pixel resize");
        assert_eq!(pty.get_winsize().unwrap(), updated);
        assert!(pty.take_sigwinch());
        assert!(!pty.take_sigwinch());
    }

    #[test]
    fn input_buffer_capacity_enforcement_and_drain_recovery() {
        let vault = SecretVault::empty("default").expect("vault");
        let policy = VirtualPtyPolicy {
            enabled: true,
            max_buffer_bytes: 8,
        };
        let mut pty = VirtualPty::new(policy, vault.redactor());
        let mut cfg = pty.get_termios().unwrap();
        cfg.echo = false;
        pty.set_termios(cfg).unwrap();

        assert_eq!(pty.write_input(b"12345678").expect("fill cap"), 8);
        assert_eq!(
            pty.write_input(b"9"),
            Err(VirtualPtyError::BufferFull { limit_bytes: 8 })
        );
        // Partial drain frees exact space.
        assert_eq!(pty.read_input(4).unwrap(), b"1234");
        assert_eq!(
            pty.write_input(b"abcde"),
            Err(VirtualPtyError::BufferFull { limit_bytes: 8 })
        );
        assert_eq!(pty.write_input(b"abcd").unwrap(), 4);
        assert_eq!(pty.read_input(16).unwrap(), b"5678abcd");
    }

    #[test]
    fn output_buffer_capacity_enforced_on_redacted_length() {
        let secret = "s3cr3t";
        let policy = SecretPolicy::new("default")
            .expect("policy")
            .add_entry(SecretPolicyEntry::new("S").expect("entry"))
            .expect("add entry");
        let mut resolved = std::collections::BTreeMap::new();
        resolved.insert("S".to_owned(), SecretValue::from_utf8(secret));
        let vault =
            SecretVault::from_resolved_pairs("default", &policy, resolved, None).expect("vault");

        // "[REDACTED]" is 10 bytes; a cap of 8 bytes must reject the 6-byte secret after redaction.
        let pty_policy = VirtualPtyPolicy {
            enabled: true,
            max_buffer_bytes: 8,
        };
        let mut pty = VirtualPty::new(pty_policy, vault.redactor());
        assert_eq!(
            pty.write_guest_output(secret.as_bytes()),
            Err(VirtualPtyError::BufferFull { limit_bytes: 8 })
        );
        // Queue remained clean; normal 8-byte payload fits, 1 extra byte overflows.
        assert_eq!(pty.write_guest_output(b"abcdefgh").unwrap(), 8);
        assert_eq!(
            pty.write_guest_output(b"!"),
            Err(VirtualPtyError::BufferFull { limit_bytes: 8 })
        );
        assert_eq!(pty.read_output(8).unwrap(), b"abcdefgh");
        assert_eq!(pty.write_guest_output(b"ok").unwrap(), 2);
        assert_eq!(pty.read_output(8).unwrap(), b"ok");
    }

    #[test]
    fn partial_chunked_reads_and_empty_eof_semantics() {
        let vault = SecretVault::empty("default").expect("vault");
        let mut pty = VirtualPty::new(VirtualPtyPolicy::enabled(), vault.redactor());
        let mut cfg = pty.get_termios().unwrap();
        cfg.echo = false;
        pty.set_termios(cfg).unwrap();

        assert!(pty.read_input(16).unwrap().is_empty());
        assert!(pty.read_output(16).unwrap().is_empty());

        pty.write_input(b"abcdef").unwrap();
        assert!(pty.read_input(0).unwrap().is_empty());
        assert_eq!(pty.read_input(2).unwrap(), b"ab");
        assert_eq!(pty.read_input(2).unwrap(), b"cd");
        assert_eq!(pty.read_input(10).unwrap(), b"ef");
        assert!(pty.read_input(10).unwrap().is_empty());

        pty.write_guest_output(b"12345").unwrap();
        assert!(pty.read_output(0).unwrap().is_empty());
        assert_eq!(pty.read_output(3).unwrap(), b"123");
        assert_eq!(pty.read_output(10).unwrap(), b"45");
        assert!(pty.read_output(10).unwrap().is_empty());
    }

    #[test]
    fn echoed_input_containing_secret_is_redacted_on_output() {
        let secret = "sk-echo-secret-424242";
        let policy = SecretPolicy::new("default")
            .expect("policy")
            .add_entry(SecretPolicyEntry::new("TOKEN").expect("entry"))
            .expect("add entry");
        let mut resolved = std::collections::BTreeMap::new();
        resolved.insert("TOKEN".to_owned(), SecretValue::from_utf8(secret));
        let vault =
            SecretVault::from_resolved_pairs("default", &policy, resolved, None).expect("vault");

        let mut pty = VirtualPty::new(VirtualPtyPolicy::enabled(), vault.redactor());
        let typed = format!("export K={secret}\r");
        pty.write_input(typed.as_bytes())
            .expect("write secret input");
        let echoed = String::from_utf8(pty.read_output(512).unwrap()).unwrap();
        assert!(!echoed.contains(secret), "echo leaked plaintext secret");
        assert!(echoed.contains("[REDACTED]"));
        assert!(echoed.ends_with("\r\n"));
    }
}
