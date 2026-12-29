//! Inherited-descriptor handoff intake.
//!
//! A runtime spawned by the unlocking process receives its handoff document
//! over inherited, read-only descriptors. The environment carries only each
//! descriptor's number — never the document, a credential, or any custody
//! root key. [`HANDOFF_FD_ENV`] is the neutral default variable; a host that
//! isolates components by name can use [`receive_handoff_from_env_var`] with
//! a caller-selected variable instead. This module is the receiving half of
//! that contract:
//!
//! - the value is a plain decimal descriptor number and nothing else;
//! - descriptors below [`MIN_HANDOFF_FD`] are refused, so a missing or
//!   misspelled setup can never fall back to reading standard input;
//! - the descriptor's access mode is verified read-only before the first
//!   read — a write-capable channel is refused, not merely unused;
//! - the document is read to end of file, refused before it can grow past
//!   [`MAX_HANDOFF_DOC_BYTES`], and parsed under the same closed rules as
//!   any other handoff;
//! - environment intake through one variable or one descriptor number can
//!   occur at most once in a process, so concurrent components can neither
//!   claim the same channel twice nor act on a descriptor number the OS may
//!   have reassigned after intake closed it;
//! - the descriptor is marked close-on-exec the moment intake claims it —
//!   no descendant exec can inherit the read end while the read runs — and
//!   closed as soon as the read finishes, while the accumulated document
//!   and read scratch zeroize before the parsed handoff takes ownership of
//!   the secrets.
//!
//! The descriptor channel is a Unix concept. Hosts on other platforms use
//! their native process-local handle-passing mechanism with the same rule:
//! the inherited environment names the handle but never carries the
//! document.

use crate::handoff::{CredentialHandoff, MAX_HANDOFF_DOC_BYTES};
use crate::kind::CredentialKind;
use anyhow::{anyhow, ensure, Result};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

/// The neutral default environment variable naming the inherited read-only
/// descriptor that carries a system credential handoff document.
///
/// This is only a default. Components that share a process or a launcher
/// can select their own variable through [`receive_handoff_from_env_var`];
/// the document itself never travels in any environment value.
pub const HANDOFF_FD_ENV: &str = "SYSTEM_CREDENTIAL_HANDOFF_FD";

/// The smallest descriptor [`receive_handoff`] accepts.
///
/// Standard input, output and error are already open in every process, so a
/// value below 3 cannot prove the host explicitly granted the descriptor —
/// it is refused as a malformed handoff channel instead of being read.
pub const MIN_HANDOFF_FD: RawFd = 3;

/// Upper bound for a caller-selected descriptor environment variable name.
/// Names use portable shell characters so the same contract can be enforced
/// by process launchers in any language.
pub const MAX_HANDOFF_FD_ENV_VAR_BYTES: usize = 128;

/// Claimed channels are intentionally never released: a closed descriptor
/// number can be reassigned by the OS, and allowing a stale environment value
/// to name that new descriptor would turn intake into an unrelated-channel
/// close. Independent variables may carry independent channels, but one name
/// and one descriptor number each admit exactly one intake in a process.
#[derive(Default)]
struct HandoffChannelClaims {
    variables: BTreeSet<String>,
    descriptors: BTreeSet<RawFd>,
}

static HANDOFF_CHANNEL_CLAIMS: OnceLock<Mutex<HandoffChannelClaims>> = OnceLock::new();

fn claim_channel(variable: &str, descriptor: RawFd) -> Result<bool> {
    let claims = HANDOFF_CHANNEL_CLAIMS.get_or_init(Mutex::default);
    let mut guard = claims
        .lock()
        .map_err(|_| anyhow!("credential_lease_handoff_fd_unavailable"))?;
    if guard.variables.contains(variable) || guard.descriptors.contains(&descriptor) {
        return Ok(false);
    }
    guard.variables.insert(variable.to_owned());
    guard.descriptors.insert(descriptor);
    Ok(true)
}

/// Receive a handoff from the descriptor named by [`HANDOFF_FD_ENV`].
///
/// Returns `Ok(None)` when the variable is absent — and when an earlier
/// call already claimed the same variable or descriptor, which a
/// disconnected runtime or a second concurrent caller observes identically.
///
/// This is the default-name convenience form of
/// [`receive_handoff_from_env_var`]; its contract and one-time intake
/// semantics are the same.
///
/// # Safety
///
/// The caller asserts the spawn contract documented by
/// [`receive_handoff_from_env_var`]: the descriptor number the variable
/// names is exclusively owned by this process — granted to it by the
/// spawning host, aliased by no other component — and may be claimed, read,
/// and closed by this call.
pub unsafe fn receive_handoff_from_env<K: CredentialKind>() -> Result<Option<CredentialHandoff<K>>>
{
    // SAFETY: forwarding does not weaken the spawn contract the caller
    // already asserted for this unsafe entry point.
    unsafe { receive_handoff_from_env_var(HANDOFF_FD_ENV) }
}

/// Receive a handoff from the descriptor named by a caller-selected
/// environment variable.
///
/// `env_var` selects only where the descriptor number is read from. It must
/// be a portable environment variable name: ASCII letters, digits, and
/// underscores, not starting with a digit, at most
/// [`MAX_HANDOFF_FD_ENV_VAR_BYTES`] bytes. Invalid names are refused as
/// `credential_lease_handoff_fd_env_invalid` before the environment is
/// consulted. Keeping names portable lets launchers and consumers in
/// different languages enforce the same contract without depending on any
/// one upper-layer product.
///
/// Returns `Ok(None)` when the variable is absent, when that variable was
/// already consumed in this process, or when the descriptor number it names
/// was already consumed through any variable. Independent variables may
/// carry independent descriptor channels for separate components in one
/// process; no channel can be consumed twice.
///
/// Intake is one-time: the first caller claims the variable and descriptor
/// through a process-local registry before touching the descriptor, so
/// concurrent callers can never both take ownership of the same descriptor,
/// and a later call can never act on a descriptor number the OS may have
/// reassigned since the first intake closed it.
///
/// The parsed number stays a plain [`RawFd`] until the platform proves it
/// names an open descriptor; only then is it claimed as an [`OwnedFd`].
/// `F_GETFD` proves the number is open — never who owns it — so claiming
/// it is the caller's contract to assert, which is why intake is `unsafe`:
/// a host that resolved the descriptor itself transfers an [`OwnedFd`]
/// through [`receive_handoff`], the safe entry point.
///
/// Intake consumes the channel but never removes the variable, so a
/// process that took its handoff still carries the now-stale number.
/// The contract therefore applies at every exec: a spawned child either
/// receives the matching descriptor under the intended variable, or starts
/// without that variable — a process spawning children with no handoff
/// grant removes the variable from the child's environment rather than
/// letting the inherited value through, where a fresh claim registry could
/// read a closed number or a descriptor the OS reassigned to something
/// unrelated.
///
/// Claiming the descriptor marks it close-on-exec, so a descendant exec'd
/// after intake can never inherit the read end itself. Until that claim
/// lands the descriptor is still inheritable: startup must run intake
/// before spawning any child the grant does not cover, so no ungranted
/// exec can escape with the channel.
///
/// # Safety
///
/// The caller asserts the spawn contract: the descriptor number `env_var`
/// names is exclusively owned by this process — granted to it by the
/// spawning host, aliased by no other component — and may be claimed, read,
/// and closed by this call. The caller also asserts the process environment
/// is not being mutated concurrently. A number another component still owns
/// is a contract violation the `F_GETFD` probe cannot detect: closing under
/// it a descriptor someone else keeps would corrupt their channel.
pub unsafe fn receive_handoff_from_env_var<K: CredentialKind>(
    env_var: &str,
) -> Result<Option<CredentialHandoff<K>>> {
    validate_env_var_name(env_var)?;
    let Some(value) = std::env::var_os(env_var) else {
        return Ok(None);
    };
    let descriptor = parse_descriptor(&value)?;
    if !claim_channel(env_var, descriptor)? {
        return Ok(None);
    }
    // The number stays outside `OwnedFd` until it is proven open:
    // `from_raw_fd` requires a live descriptor its caller exclusively
    // owns, so an unverified number can never be wrapped.
    ensure!(
        // SAFETY: `fcntl` accepts any number and reports whether it
        // currently names an open descriptor.
        unsafe { libc::fcntl(descriptor, libc::F_GETFD) } != -1,
        "credential_lease_handoff_fd_unavailable"
    );
    // SAFETY: the spawn contract grants this process exclusive ownership
    // of the descriptor the variable names — the same ownership transfer
    // `receive_handoff` requires of a direct caller — and the probe just
    // proved the descriptor open.
    let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
    receive_handoff(descriptor).map(Some)
}

/// Receive a handoff from an inherited read-only descriptor.
///
/// The descriptor must be open read-only: the grant is a one-way channel,
/// so a descriptor whose access mode allows writing is refused as
/// `credential_lease_handoff_fd_invalid` before any byte is read — a
/// read-write end could carry material back to the producer even where
/// the read side supplies a perfectly valid document.
///
/// The descriptor's ownership transfers to this call — an [`OwnedFd`], not
/// a borrowed number — so it can never close a descriptor the caller still
/// owns. It is marked close-on-exec the moment the claim lands — a
/// descendant exec'd during the bounded read can never inherit the read
/// end — and it is closed once the read finishes, including when the
/// document is refused. The returned handoff owns its own secret copies;
/// the accumulated document and read scratch zeroize on drop, on the
/// success path and on every refusal path.
///
/// The document accumulator is reserved to [`MAX_HANDOFF_DOC_BYTES`] before
/// the first read, so it is exactly one allocation that can never grow:
/// appending never relocates the buffer and never releases an unscrubbed
/// copy of the secret material read so far. The read scratch is a
/// [`Zeroizing`] array, so the last chunk's bytes are wiped on every exit
/// path too.
///
/// The descriptor is read and closed through platform calls directly so
/// retryable interrupts, terminal channel failures, and exactly-once close
/// ownership remain explicit in this module.
pub fn receive_handoff<K: CredentialKind>(descriptor: OwnedFd) -> Result<CredentialHandoff<K>> {
    ensure!(
        descriptor.as_raw_fd() >= MIN_HANDOFF_FD,
        "credential_lease_handoff_fd_invalid"
    );
    // The contract grants a read-only channel: a descriptor opened
    // read-write or write-only is refused before the first read — a
    // write-capable end could carry material back to the producer, and
    // a read-write descriptor can answer a bounded read without ever
    // being the one-way channel the grant requires. A flags query that
    // cannot answer means the descriptor cannot serve the channel at
    // all: refused as unavailable, not as a contract violation.
    let flags =
        // SAFETY: `descriptor` is a live descriptor owned by this call.
        unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFL) };
    ensure!(flags != -1, "credential_lease_handoff_fd_unavailable");
    ensure!(
        flags & libc::O_ACCMODE == libc::O_RDONLY,
        "credential_lease_handoff_fd_invalid"
    );
    // Claiming ownership also marks the descriptor close-on-exec: the
    // bounded read below can span a concurrent spawn, and a descendant
    // inheriting the read end would hold the secret-bearing channel open
    // past intake even where that child follows the grant rule and clears
    // the variable. The window before this claim — process start to
    // intake — is the startup rule [`receive_handoff_from_env_var`]
    // documents: no exec the grant does not cover may run before intake
    // owns the descriptor.
    ensure!(
        // SAFETY: `descriptor` is a live descriptor owned by this call.
        unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "credential_lease_handoff_fd_unavailable"
    );
    let owned = OwnedDescriptor(descriptor.into_raw_fd());
    // Reserved to the intake bound: the bound check below then guarantees
    // `extend_from_slice` never reallocates, so no superseded allocation
    // holding secret material is ever released unwiped.
    let mut document = Zeroizing::new(Vec::with_capacity(MAX_HANDOFF_DOC_BYTES));
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    loop {
        // SAFETY: `owned` has exclusive ownership of the descriptor for the
        // whole loop, and the buffer is valid for `chunk.len()` writes.
        let read = unsafe {
            libc::read(
                owned.0,
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                chunk.len(),
            )
        };
        if read == 0 {
            break;
        }
        if read < 0 {
            // A signal can interrupt a blocking read; anything else —
            // including a closed descriptor — is an unavailable channel.
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("credential_lease_handoff_fd_unavailable"));
        }
        let read = read.unsigned_abs();
        ensure!(
            document.len() + read <= MAX_HANDOFF_DOC_BYTES,
            "credential_lease_handoff_invalid"
        );
        document.extend_from_slice(&chunk[..read]);
    }
    drop(owned);
    CredentialHandoff::from_json(&document)
}

/// Closes the received descriptor exactly once, on every exit path.
struct OwnedDescriptor(RawFd);

impl Drop for OwnedDescriptor {
    fn drop(&mut self) {
        // SAFETY: into_raw_fd transferred sole ownership to this guard.
        // Close exactly once even on read failure; retrying could close a reused fd.
        unsafe { libc::close(self.0) };
    }
}

/// Validate a caller-selected environment variable name. Portable names are
/// shell-compatible ASCII identifiers: letters, digits and underscores, not
/// starting with a digit.
fn validate_env_var_name(env_var: &str) -> Result<()> {
    let first = env_var.as_bytes().first().copied().unwrap_or_default();
    ensure!(
        env_var.len() <= MAX_HANDOFF_FD_ENV_VAR_BYTES
            && (first == b'_' || first.is_ascii_alphabetic())
            && env_var
                .bytes()
                .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric()),
        "credential_lease_handoff_fd_env_invalid"
    );
    Ok(())
}

/// Parse the environment value as a decimal descriptor number. A value that
/// is not a plain unsigned decimal — a path, a JSON document, anything that
/// might hold material — is refused with a stable code and never echoed.
fn parse_descriptor(value: &OsString) -> Result<RawFd> {
    let text = value
        .to_str()
        .ok_or_else(|| anyhow!("credential_lease_handoff_fd_invalid"))?;
    ensure!(
        !text.is_empty() && text.len() <= 10 && text.bytes().all(|byte| byte.is_ascii_digit()),
        "credential_lease_handoff_fd_invalid"
    );
    let descriptor = text
        .parse::<i32>()
        .map_err(|_| anyhow!("credential_lease_handoff_fd_invalid"))?;
    ensure!(
        descriptor >= MIN_HANDOFF_FD,
        "credential_lease_handoff_fd_invalid"
    );
    Ok(descriptor)
}
