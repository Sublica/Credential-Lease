# Inherited Descriptor Handoff

On Unix, the handoff document can cross from the unlocking process to one
runtime through an inherited read-only file descriptor. The environment is
part of the channel contract, but it carries only the descriptor number —
never the document, a credential, or a custody root key.

## Environment names

`credential_lease::handoff_fd::HANDOFF_FD_ENV` is the neutral default:

```text
SYSTEM_CREDENTIAL_HANDOFF_FD
```

A launcher or component that needs its own namespace may choose another
portable name and pass it to `receive_handoff_from_env_var`. Portable names
are ASCII letters, digits, and underscores, do not start with a digit, and
are at most 128 bytes. Invalid names are refused before the environment is
consulted. Independent variables may carry independent descriptor channels
for separate components in one process; a given variable name or descriptor
number can drive environment intake at most once in that process.

## Producer rules

The producing process:

1. creates a one-way, process-local channel — normally a pipe — and makes
   its read end available to exactly one intended child;
2. writes the serialized `HandoffDocument` to the channel and closes its
   own write end when the projection is complete;
3. starts the child with the read end inherited at a descriptor number at
   least 3, and sets the selected environment variable to that decimal
   number;
4. never places the document or secret material in the environment;
5. removes the variable from the environment of every child that is not
   the intended recipient. A consumed variable otherwise remains as a stale
   number that can name a closed or reassigned descriptor in a descendant.

Ownership is part of the grant: the descriptor number names a descriptor
exclusively owned by the receiving process. A descriptor another component
still owns must not be passed through the unsafe environment intake.

## Receiver rules

The receiving process runs intake before spawning any ungranted child. It
normally calls:

```rust
let handoff = unsafe { credential_lease::receive_handoff_from_env::<Kind>()? };
```

or, for a caller-selected name:

```rust
let handoff = unsafe {
    credential_lease::receive_handoff_from_env_var::<Kind>("COMPONENT_CREDENTIAL_FD")?
};
```

The `unsafe` environment entry points assert the ownership grant above. A
component that already resolved and owns the descriptor instead uses the
safe `receive_handoff(OwnedFd)` entry point: ownership moves into intake,
so the call cannot close a descriptor the caller still owns. This is the
cross-component borrowing boundary — components transfer an owned channel
or consume a process grant; they never borrow or copy another component's
custody root.

Intake verifies that the descriptor is read-only, marks it close-on-exec,
reads at most the documented handoff size bound, closes it, and parses the
document under the closed schema rules. Every refusal is fail-closed and
stable:

| Code | Meaning |
| --- | --- |
| `credential_lease_handoff_fd_env_invalid` | The caller-selected environment variable name is outside the portable-name contract. |
| `credential_lease_handoff_fd_invalid` | The environment value is not a plain decimal descriptor number, names a descriptor below 3, or the descriptor is not read-only. |
| `credential_lease_handoff_fd_unavailable` | The descriptor cannot be claimed or read as an open channel. |
| `credential_lease_handoff_invalid` | The bytes read from the channel are not a valid closed handoff document. |

After parsing, rebuild the process-bound lease with
`CredentialLease::from_handoff(handoff, epoch_source)` or install it into a
`CredentialSlot`. The lease semantics in [handoff.md](handoff.md) then
apply unchanged.
