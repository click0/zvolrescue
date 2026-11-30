//! Pool walking on top of [`zvolrescue_io::BlockSource`].
//!
//! Planned modules (see `docs/SPEC.md` §8.2): `vdev`, `zio`, `dmu`, `dsl`,
//! `zvol`, `zpl`, `carve`. Phase 0 provides label scanning of single
//! members ([`vdev`]) and assembly of the scanned members into pools
//! ([`pool`]); [`zio`] reads and verifies blocks through them; [`dmu`]
//! walks object block trees and dnode arrays; [`zap`] reads whole ZAP
//! objects; [`dsl`] walks the MOS into a dataset tree; [`zvol`] extracts a
//! volume's data object. [`lineage`] tells whether one transaction group
//! was made from another. [`zeropoint`] recovers a member's vdev base from
//! surviving uberblocks when its labels are gone. [`fixture`] builds
//! synthetic members for tests, and [`damaged`] builds them with damage
//! under their checksums, for the fuzz target `pool`.

pub mod bind;
pub mod carve;
pub mod crypt;
pub mod damaged;
pub mod dmu;
pub mod dsl;
pub mod fixture;
pub mod hash;
pub mod hints;
pub mod lineage;
pub mod pointers;
pub mod pool;
pub mod spacemap;
pub mod vdev;
pub mod zap;
pub mod zeropoint;
pub mod zil;
pub mod zio;
pub mod zpl;
pub mod zvol;
