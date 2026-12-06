---
name: credential-lease-sdk
description: Embed credential-lease in a Rust host — handoff documents, process-bound leases, epoch revocation, host custody ports.
---

# credential-lease SDK mode

Embed `credential-lease`; it owns handoff documents, lease lifetime and
revocation checks. Custody of persisted secrets goes through the workspace's
`credential-lease-keychain` backend, and owner authorization stays with the
host. There is no daemon to install.

## When to use

- A runtime needs process-bound credential access without owning custody.
- The host can supply a credential-kind family and a live epoch source.

## Canonical calls

```rust
let handoff = credential_lease::CredentialHandoff::<Kind>::from_json(document.expose_bytes())?;
let lease = credential_lease::CredentialLease::from_handoff(handoff, epoch_source)?;
let secret = lease.resolve(kind)?;

// Unix subprocess intake, when the launcher granted an inherited descriptor:
let received = unsafe { credential_lease::receive_handoff_from_env::<Kind>()? };
// Or select the launcher's variable explicitly:
let received = unsafe {
    credential_lease::receive_handoff_from_env_var::<Kind>("COMPONENT_CREDENTIAL_FD")?
};
```

The host supplies `Kind`, the authorized secret-bearing document, the epoch
source and the selected kind. Use `SecretBytes` and `LeasedCredential::new`
when constructing the handoff. See `crates/credential-lease/tests/handoff_flow.rs`
for an executable synthetic document flow and `crates/credential-lease/tests/fd_handoff.rs`
for subprocess descriptor intake. Hosts that need process-wide port lookup
can install their `CustodyPort` through `port::install` and access it through
`port::require`.

## Rules that keep the contract

- Secrets use the crate-owned zeroizing, redacted `SecretBytes` type. Convert
  other custody buffer types at the host boundary, not inside this crate.
- The only secret-bearing serialized form is `HandoffDocument`, carried over
  an explicitly authorized process-local channel, never a file, log,
  inventory, environment value or configuration document. On Unix the default
  descriptor variable is `SYSTEM_CREDENTIAL_HANDOFF_FD`; callers may select a
  portable component-specific variable through `receive_handoff_from_env_var`.
- Environment descriptor intake is unsafe because the caller asserts exclusive
  ownership of the numbered descriptor. A component that already owns the
  descriptor uses safe `receive_handoff(OwnedFd)`. Independent components may
  use independent variable names; a given variable name or descriptor number
  can drive environment intake only once per process.
- Every resolution checks lease lifetime and the host's current custody epoch.
  Revocation is a refusal; custody rotates one epoch in O(1) independent of
  lease count, and obtaining another lease requires host authorization.
- The `credential-lease` contract crate performs no custody. The workspace
  ships the keyring backend as `credential-lease-keychain`: protected macOS
  Keychain items, fail-closed (`Keychain::selected()` is `None`) elsewhere.
  Read item values only through `SecretBytes` and check provenance through
  `KeychainItem::provenance()`.
- Owner authorization stays host-side: the host runs prompts, sessions and
  revocation and hands the backend an already-authorized
  `KeychainAuthContext`. Host ports must preserve that custody boundary.
