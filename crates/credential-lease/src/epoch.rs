//! The revocation signal behind a lease.
//!
//! A lease is valid only while the custody owner's active epoch still equals
//! the epoch the lease was minted under. The host supplies the epoch; the
//! lease consults it on every credential resolution — there is no cached
//! authorization window — so the source should be cheap to consult.
//!
//! A custody owner rotates the epoch to revoke every outstanding lease at
//! once — credential rotation, lock, or reset all mint a new epoch, so a
//! stale lease dies on its next use without the runtime restarting. The
//! revocation operation is O(1) independent of lease count: custody changes
//! one epoch value and never enumerates, notifies, or cleans up individual
//! leases. Each lease performs one comparison through this source when it is
//! used, so hosts should keep the source cheap and process-local where their
//! custody design allows it.

use anyhow::Result;

/// The custody owner's current epoch.
///
/// `Ok(None)` means no epoch is active — nothing is unlocked, so every lease
/// fails closed as revoked.
pub trait LeaseEpochSource: Send + Sync {
    /// The epoch the custody owner currently recognizes, or `Ok(None)`
    /// when nothing is unlocked and every lease must fail closed.
    fn active_epoch(&self) -> Result<Option<String>>;
}
