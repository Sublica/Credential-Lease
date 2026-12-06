# Integration modes

One way to consume this workspace: **SDK — embed the crates**. The
`credential-lease` crate is a contract layer — handoff document,
process-bound lease, epoch revocation signal, custody port — not a daemon,
so there is no sidecar to run. The `credential-lease-keychain` crate is the
workspace's OS-keychain custody backend; a host that keeps secrets in the
system keyring embeds it as well.

## SDK — embed the crate

```toml
[dependencies]
credential-lease = "0.3"
credential-lease-keychain = "0.1" # OS-keychain custody backend
```

Construct credentials with SecretBytes and LeasedCredential::new, validate a
CredentialHandoff::new, and rebuild the receiving lease with
CredentialLease::from_handoff(handoff, epoch_source). Resolve a declared
CredentialKind through lease.resolve(kind). On Unix, a spawned runtime can
receive the document through the neutral `SYSTEM_CREDENTIAL_HANDOFF_FD`
default or a caller-selected environment variable with
`receive_handoff_from_env_var`; the environment carries only the descriptor
number. The complete deterministic document flow is in
crates/credential-lease/tests/handoff_flow.rs, and the synthetic subprocess
descriptor flow is in crates/credential-lease/tests/fd_handoff.rs.

Boundary rules the consumer relies on:

- **Custody goes through `credential-lease-keychain`** — the backend stores
  protected items in the system keyring (the macOS Keychain; `None`, so
  fail-closed, elsewhere). Item values cross its API only as `SecretBytes`;
  copied items expose a typed provenance projection, never the raw platform
  dictionary.
- **Owner authorization stays with the host** — prompts, sessions and
  revocation never enter this workspace; the backend only consumes an
  already-authorized `KeychainAuthContext`. The `credential-lease` contract
  crate itself performs no custody.
- **Secret bytes serialize only in `HandoffDocument`** — the secret-bearing
  document travels only through a process-local channel, never disks, logs,
  environment values or configuration. Inventories, debug projections and
  error output contain no secret material.
- **Descriptor intake is ownership-based** — independent components may use
  independent environment names, while a given variable name or descriptor
  number can drive environment intake only once in a process. A component
  that already owns the descriptor uses the safe `receive_handoff(OwnedFd)`
  transfer interface.
- **Process-bound** — a lease is bound to the receiving process and epoch;
  revocation is a signal the host reads, not a callback it must trust.
  Custody rotates one epoch value in O(1) independent of lease count, and
  every outstanding lease fails on its next resolution.

## Skills

- `skills/sdk/` — embedding guidance (handoff, leases, epochs, custody port,
  keychain backend).
