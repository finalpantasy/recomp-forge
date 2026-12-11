//! recomp-oracle: differential testing of recompiled functions against Unicorn.

pub mod abi;
pub mod case;
pub mod diff;
pub mod dll;
pub mod emu;
pub mod fixtures;
#[cfg(all(windows, target_arch = "x86_64", feature = "forms"))]
pub mod forms;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod native;

pub use abi::{GuestMem, GuestRegs, GuestRegsA64, GuestRegsX64};
pub use case::{Case, Input};
pub use diff::{run_diff, shrink, Oracle, Report};
pub use emu::{Candidate, Reference};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use native::NativeRef;
