//! End-to-end inherited-descriptor handoff: the parent mints a lease,
//! projects it into a handoff document, and writes that document to a
//! one-way pipe whose read end is inherited by an exec'd child. The child
//! rebuilds its own process-bound lease through the neutral default variable
//! or a caller-selected variable, resolves the secret, and reports success
//! over a second inherited descriptor.
//!
//! The parent test binary is reused as the child. The `fd_handoff_child_entry`
//! test checks the absent-grant case during an ordinary run.

#![cfg(unix)]

use anyhow::Result;
use credential_lease::credential::LeasedCredential;
use credential_lease::epoch::LeaseEpochSource;
use credential_lease::handoff_fd::{
    receive_handoff, receive_handoff_from_env, receive_handoff_from_env_var, HANDOFF_FD_ENV,
};
use credential_lease::kind::CredentialKind;
use credential_lease::lease::CredentialLease;
use credential_lease::SecretBytes;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

const CHILD_MODE_ENV: &str = "CREDENTIAL_LEASE_FD_TEST_MODE";
const CHILD_ENV_NAME_ENV: &str = "CREDENTIAL_LEASE_FD_TEST_ENV_NAME";
const RESULT_FD_ENV: &str = "CREDENTIAL_LEASE_RESULT_FD";
const CUSTOM_ENV: &str = "COMPONENT_LOCAL_CREDENTIAL_FD";
const LEASED_VALUE: &[u8] = b"fd-handoff-synthetic-value-3f9c1b7e";
const EPOCH: &str = "00000000-0000-4000-8000-0000000000fd";
const CREDENTIAL_ID: &str = "00000000-0000-4000-8000-0000000000aa";
const OK_FRAME: &[u8] = b"OK\n";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    Api,
}

impl CredentialKind for Kind {
    const HANDOFF_SCHEMA: &'static str = "test.credential-lease.handoff.v1";

    fn as_str(self) -> &'static str {
        "api"
    }

    fn from_str(value: &str) -> Option<Self> {
        (value == "api").then_some(Self::Api)
    }
}

struct FixedEpoch(String);

impl LeaseEpochSource for FixedEpoch {
    fn active_epoch(&self) -> Result<Option<String>> {
        Ok(Some(self.0.clone()))
    }
}

fn epoch_source() -> Arc<dyn LeaseEpochSource> {
    Arc::new(FixedEpoch(EPOCH.to_owned()))
}

fn handoff_document() -> Vec<u8> {
    let mut credentials = BTreeMap::new();
    credentials.insert(
        Kind::Api,
        vec![LeasedCredential::new(
            CREDENTIAL_ID.to_owned(),
            SecretBytes::try_from_bytes(LEASED_VALUE.to_vec()).unwrap(),
            None,
        )
        .unwrap()],
    );
    let lease = CredentialLease::new(
        credentials,
        Duration::from_secs(60),
        EPOCH.to_owned(),
        epoch_source(),
    )
    .unwrap();
    lease
        .handoff_projection()
        .unwrap()
        .to_json()
        .unwrap()
        .expose_bytes()
        .to_vec()
}

fn pipe() -> (RawFd, RawFd) {
    let mut descriptors = [0; 2];
    // SAFETY: `pipe` writes exactly two descriptors into the array.
    assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
    close_on_exec(descriptors[0]);
    close_on_exec(descriptors[1]);
    (descriptors[0], descriptors[1])
}

fn close_on_exec(descriptor: RawFd) {
    assert_eq!(
        // SAFETY: `descriptor` was just created by this process.
        unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) },
        0
    );
}

fn close_fd(descriptor: RawFd) {
    // SAFETY: the caller owns `descriptor` and does not use it afterwards.
    unsafe { libc::close(descriptor) };
}

struct ChildReport {
    status: ExitStatus,
    frame: Vec<u8>,
}

fn spawn_child(env_name: Option<&str>) -> ChildReport {
    let (handoff_read, handoff_write) = pipe();
    let (result_read, result_write) = pipe();
    // SAFETY: `handoff_write` is owned by this process and is closed exactly
    // once when the `File` drops after the document is written.
    let mut writer = unsafe { File::from_raw_fd(handoff_write) };
    writer.write_all(&handoff_document()).unwrap();
    drop(writer);

    let executable = std::env::current_exe().expect("test binary path");
    let mut command = Command::new(executable);
    command
        .args(["--exact", "fd_handoff_child_entry", "--nocapture"])
        .env(CHILD_MODE_ENV, "consume")
        .env(RESULT_FD_ENV, "4")
        .env_remove(HANDOFF_FD_ENV)
        .env_remove(CHILD_ENV_NAME_ENV)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
    if let Some(env_name) = env_name {
        command.env(env_name, "3").env(CHILD_ENV_NAME_ENV, env_name);
    } else {
        command.env(HANDOFF_FD_ENV, "3");
    }
    // SAFETY: the closure only performs async-signal-safe descriptor
    // operations between fork and exec.
    unsafe {
        command.pre_exec(move || {
            // Move both sources out of the 3/4 target range first, so a
            // source that happens to already be 3 or 4 cannot be clobbered
            // by the other duplication.
            let handoff_source = libc::fcntl(handoff_read, libc::F_DUPFD, 60);
            if handoff_source < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let result_source = libc::fcntl(result_write, libc::F_DUPFD, 61);
            if result_source < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(handoff_source, 3) < 0 || libc::dup2(result_source, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // dup2 clears close-on-exec on the target already; set it
            // explicitly so the inherited pair is exactly 3 and 4.
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 || libc::fcntl(4, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(handoff_source);
            libc::close(result_source);
            Ok(())
        });
    }
    let mut child = command.spawn().expect("spawn handoff child");
    close_fd(handoff_read);
    close_fd(result_write);
    // SAFETY: `result_read` is owned by this process and is closed exactly
    // once when the `File` drops.
    let mut result = unsafe { File::from_raw_fd(result_read) };
    let status = child.wait().expect("wait for handoff child");
    let mut frame = Vec::new();
    result.read_to_end(&mut frame).unwrap();
    ChildReport { status, frame }
}

#[test]
fn synthetic_child_receives_handoff_through_default_env() {
    let report = spawn_child(None);
    assert!(report.status.success(), "child status: {:?}", report.status);
    assert_eq!(report.frame, OK_FRAME);
}

#[test]
fn synthetic_child_receives_handoff_through_custom_env() {
    let report = spawn_child(Some(CUSTOM_ENV));
    assert!(report.status.success(), "child status: {:?}", report.status);
    assert_eq!(report.frame, OK_FRAME);
}

#[test]
fn caller_selected_env_names_are_validated() {
    // given a caller-selected name outside the portable contract, intake
    // fails before consulting the environment or claiming a channel
    // SAFETY: the invalid name is rejected before any descriptor can be claimed.
    let error = unsafe { receive_handoff_from_env_var::<Kind>("1INVALID") }.unwrap_err();
    assert_eq!(error.to_string(), "credential_lease_handoff_fd_env_invalid");
}

#[test]
fn write_capable_descriptor_is_refused_before_reading() {
    // given a socket end whose access mode permits writing, when it is
    // offered through the safe owned-descriptor interface, then intake
    // refuses the channel before treating it as a one-way handoff
    let mut pair = [0; 2];
    assert_eq!(
        // SAFETY: `socketpair` writes exactly two descriptors into the array.
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) },
        0
    );
    // SAFETY: `pair[0]` is owned by this test and transfers into intake.
    let descriptor = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let error = receive_handoff::<Kind>(descriptor).unwrap_err();
    assert_eq!(error.to_string(), "credential_lease_handoff_fd_invalid");
    close_fd(pair[1]);
}

#[test]
fn fd_handoff_child_entry() {
    if std::env::var_os(CHILD_MODE_ENV).is_none() {
        let absent = format!("UNASSIGNED_CHANNEL_{}", std::process::id());
        assert!(std::env::var_os(&absent).is_none());
        // SAFETY: the private, absent name grants no descriptor.
        assert!(unsafe { receive_handoff_from_env_var::<Kind>(&absent) }
            .unwrap()
            .is_none());
        return;
    }
    let env_name = std::env::var(CHILD_ENV_NAME_ENV).ok();
    let received = if let Some(env_name) = env_name.as_deref() {
        // SAFETY: the parent test grants fd 3 exclusively to this child for
        // exactly this intake; no other component aliases it.
        unsafe { receive_handoff_from_env_var::<Kind>(env_name) }
    } else {
        // SAFETY: the parent test grants fd 3 exclusively to this child for
        // exactly this intake; no other component aliases it.
        unsafe { receive_handoff_from_env::<Kind>() }
    }
    .unwrap()
    .expect("handoff variable present");
    let runtime = CredentialLease::from_handoff(received, epoch_source()).unwrap();
    let resolved = runtime.resolve(Kind::Api).unwrap();
    assert_eq!(resolved.expose_bytes(), LEASED_VALUE);

    // The same child cannot consume the same named channel a second time.
    let second = if let Some(env_name) = env_name.as_deref() {
        // SAFETY: this is the negative half of the same single-grant child.
        unsafe { receive_handoff_from_env_var::<Kind>(env_name) }
    } else {
        // SAFETY: this is the negative half of the same single-grant child.
        unsafe { receive_handoff_from_env::<Kind>() }
    }
    .unwrap();
    assert!(second.is_none());

    let result_fd = std::env::var(RESULT_FD_ENV)
        .unwrap()
        .parse::<RawFd>()
        .unwrap();
    // SAFETY: fd 4 is the result channel granted by the parent test, the
    // frame is valid for its length, and the small write either completes or
    // the child fails its status assertion.
    let written = unsafe {
        libc::write(
            result_fd,
            OK_FRAME.as_ptr().cast::<libc::c_void>(),
            OK_FRAME.len(),
        )
    };
    assert_eq!(written, OK_FRAME.len() as isize);
}
