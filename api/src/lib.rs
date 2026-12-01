//! Proving limits, errors and build information for leanVM. Applications can import these types from `shimvm`.

use std::fmt;
use std::ops::RangeInclusive;

mod affinity;

/// The proof protocol version that `shimvm` checks against leanVM at compile time.
pub const PROTOCOL_VERSION: u32 = 1;

/// The rates and node sizes a prover handle accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum number of raw leanXMSS and leanSPHINCS signatures combined per node. `None` leaves the count
    /// uncapped.
    pub leaf_cap: Option<usize>,
    /// Maximum number of child proofs per node.
    pub fan_in: usize,
    /// Inclusive range of `log_inv_rate` values accepted by the handle.
    pub rates: RangeInclusive<usize>,
}

/// An error from `Prover::new`.
///
/// The caller can correct an invalid configuration, core set or CPU tier and try again. Once the process has
/// claimed a handle, creating another requires a restart, even if warm-up failed or the caller dropped the handle.
#[derive(Debug)]
#[non_exhaustive]
pub enum NewError {
    /// The lower bound of `allowed_rates` exceeds its upper bound.
    EmptyRates { low: usize, high: usize },
    /// An endpoint of `allowed_rates` falls outside the supported range.
    RateOutOfRange {
        rate: usize,
        supported: RangeInclusive<usize>,
    },
    /// The child limit must be between one and leanVM's maximum, inclusive.
    InvalidFanIn { fan_in: usize, max: usize },
    /// The core set is empty.
    NoCores,
    /// A CPU ID appears more than once.
    DuplicateCore(usize),
    /// A CPU ID exceeds the range of the affinity mask.
    CoreOutOfRange { core: usize, limit: usize },
    /// The system could not apply or confirm the requested CPU mask.
    CoresRefused(std::io::Error),
    /// `LEANVM_TIER` names a CPU tier unavailable to this build on this host.
    UnknownTier { name: String, available: Vec<String> },
    /// The process has already claimed its handle. The claim survives both startup failure and handle drop.
    HandleExists,
    /// The prover could not produce or verify a warm-up proof.
    WarmUp(String),
}

impl fmt::Display for NewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRates { low, high } => write!(f, "allowed_rates [{low}, {high}] is empty"),
            Self::RateOutOfRange { rate, supported } => {
                write!(f, "rate {rate} is outside {}..={}", supported.start(), supported.end())
            }
            Self::InvalidFanIn { fan_in, max } => write!(f, "fan-in {fan_in} is outside 1..={max}"),
            Self::NoCores => write!(f, "the core set is empty"),
            Self::DuplicateCore(core) => write!(f, "core {core} appears twice in the core set"),
            Self::CoreOutOfRange { core, limit } => write!(f, "core {core} is not below {limit}"),
            Self::CoresRefused(error) => write!(f, "the core set was refused: {error}"),
            Self::UnknownTier { name, available } => {
                write!(f, "LEANVM_TIER={name}: this build runs {available:?} on this CPU")
            }
            Self::HandleExists => write!(f, "a prover handle was already claimed in this process"),
            Self::WarmUp(reason) => write!(f, "the warm-up failed: {reason}"),
        }
    }
}

impl std::error::Error for NewError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CoresRefused(error) => Some(error),
            _ => None,
        }
    }
}

/// The reason a node could not be proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The node's inputs are inconsistent. The message is for diagnostics and may change between releases.
    InvalidInput(String),
    /// A raw signature failed validation. Some invalid signatures surface later as [`Self::ProvingFailed`].
    InvalidSignature,
    /// A child proof failed validation. Some invalid children surface later as [`Self::ProvingFailed`].
    InvalidChild,
    /// An invalid input passed the initial checks, or the node was too large to prove.
    ProvingFailed,
    /// The prover ran out of memory for this node. The handle remains usable.
    OutOfMemory,
    /// The requested rate falls outside [`Limits::rates`]. The prover skips the entire batch.
    RateNotAllowed {
        rate: usize,
        allowed: RangeInclusive<usize>,
    },
    /// The node exceeds [`Limits::leaf_cap`] or [`Limits::fan_in`]. The counts describe the submitted node.
    NodeTooLarge { signatures: usize, children: usize },
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(f, "invalid input: {reason}"),
            Self::InvalidSignature => write!(f, "a raw signature is invalid"),
            Self::InvalidChild => write!(f, "a child is invalid"),
            Self::ProvingFailed => write!(f, "proving failed"),
            Self::OutOfMemory => write!(f, "the prover ran out of memory"),
            Self::RateNotAllowed { rate, allowed } => {
                write!(f, "rate {rate} is outside {}..={}", allowed.start(), allowed.end())
            }
            Self::NodeTooLarge { signatures, children } => {
                write!(
                    f,
                    "a node of {signatures} signatures and {children} children exceeds the limits"
                )
            }
        }
    }
}

impl std::error::Error for ProveError {}

/// Prover and build details for logs and metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Implementation {
    /// Name of the leanVM prover.
    pub prover: &'static str,
    /// CPU tier selected at runtime. `"base"` uses the binary's baseline instruction set.
    pub tier: String,
    /// CPU features on the prover's feature list that this host supports.
    pub cpu_features: Vec<&'static str>,
    /// CPU features on the same list enabled at compile time.
    pub build_features: Vec<&'static str>,
    /// The `shimvm` crate version.
    pub version: &'static str,
    /// Abbreviated Git commit ID of the leanVM dependency.
    pub leanvm: &'static str,
}

/// Internal support for the `shimvm` crate.
#[doc(hidden)]
pub mod __private {
    use super::{Limits, NewError, ProveError};
    use std::collections::HashSet;
    use std::ops::RangeInclusive;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::Implementation;
    pub use crate::affinity::{Widened, current_cores};

    /// Records the CPU features detected on the host and enabled at build time.
    pub fn implementation(
        prover: &'static str,
        tier: String,
        version: &'static str,
        leanvm: &'static str,
    ) -> Implementation {
        Implementation {
            prover,
            tier,
            cpu_features: cpu_features(),
            build_features: build_features(),
            version,
            leanvm,
        }
    }

    /// Counts of the raw signatures and child proofs submitted in one node.
    #[derive(Clone, Copy, Debug)]
    pub struct NodeShape {
        pub lean_xmss: usize,
        pub lean_sphincs: usize,
        pub children: usize,
    }

    /// Checks the inclusive rate bounds and child limit before constructing [`Limits`].
    pub fn limits(
        rates: [usize; 2],
        leaf_cap: Option<usize>,
        fan_in: usize,
        supported_rates: RangeInclusive<usize>,
        max_fan_in: usize,
    ) -> Result<Limits, NewError> {
        let [low, high] = rates;
        if low > high {
            return Err(NewError::EmptyRates { low, high });
        }
        if let Some(&rate) = rates.iter().find(|rate| !supported_rates.contains(rate)) {
            return Err(NewError::RateOutOfRange {
                rate,
                supported: supported_rates,
            });
        }
        if fan_in == 0 || fan_in > max_fan_in {
            return Err(NewError::InvalidFanIn {
                fan_in,
                max: max_fan_in,
            });
        }
        Ok(Limits {
            leaf_cap,
            fan_in,
            rates: low..=high,
        })
    }

    pub fn check_rate(limits: &Limits, rate: usize) -> Result<(), ProveError> {
        if limits.rates.contains(&rate) {
            Ok(())
        } else {
            Err(ProveError::RateNotAllowed {
                rate,
                allowed: limits.rates.clone(),
            })
        }
    }

    pub fn check_node(limits: &Limits, node: NodeShape) -> Result<(), ProveError> {
        let signatures = node.lean_xmss + node.lean_sphincs;
        if limits.leaf_cap.is_some_and(|cap| signatures > cap) || node.children > limits.fan_in {
            Err(ProveError::NodeTooLarge {
                signatures,
                children: node.children,
            })
        } else {
            Ok(())
        }
    }

    /// Exclusive upper bound for CPU IDs in a Linux affinity mask.
    #[cfg(target_os = "linux")]
    pub const CORE_LIMIT: usize = libc::CPU_SETSIZE as usize;
    #[cfg(not(target_os = "linux"))]
    pub const CORE_LIMIT: usize = usize::MAX;

    /// Checks that the set contains at least one CPU and that each ID is unique and below [`CORE_LIMIT`].
    pub fn validate_cores(cores: &[usize]) -> Result<(), NewError> {
        if cores.is_empty() {
            return Err(NewError::NoCores);
        }
        let mut seen = HashSet::new();
        for &core in cores {
            if core >= CORE_LIMIT {
                return Err(NewError::CoreOutOfRange {
                    core,
                    limit: CORE_LIMIT,
                });
            }
            if !seen.insert(core) {
                return Err(NewError::DuplicateCore(core));
            }
        }
        Ok(())
    }

    /// Claims the process-wide prover handle. The claim is permanent because leanVM fixes the pool size at startup.
    pub fn claim() -> Result<(), NewError> {
        static CLAIMED: AtomicBool = AtomicBool::new(false);
        if CLAIMED.swap(true, Ordering::AcqRel) {
            Err(NewError::HandleExists)
        } else {
            Ok(())
        }
    }

    /// Keep this list in sync with `GATED` in leanVM's `experimental_dispatch/src/tiers.rs`.
    #[cfg(target_arch = "x86_64")]
    const FEATURES: &[&str] = &[
        "avx2",
        "pclmulqdq",
        "bmi2",
        "vpclmulqdq",
        "gfni",
        "avx512f",
        "avx512bw",
        "avx512vbmi",
    ];
    #[cfg(target_arch = "aarch64")]
    const FEATURES: &[&str] = &["aes", "sha3"];
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const FEATURES: &[&str] = &[];

    /// Returns the listed CPU features detected on this host.
    pub fn cpu_features() -> Vec<&'static str> {
        FEATURES.iter().copied().filter(|feature| on_cpu(feature)).collect()
    }

    /// Returns the listed CPU features enabled when compiling this crate.
    pub fn build_features() -> Vec<&'static str> {
        FEATURES.iter().copied().filter(|feature| in_build(feature)).collect()
    }

    #[cfg(target_arch = "x86_64")]
    fn on_cpu(feature: &str) -> bool {
        match feature {
            "avx2" => std::arch::is_x86_feature_detected!("avx2"),
            "pclmulqdq" => std::arch::is_x86_feature_detected!("pclmulqdq"),
            "bmi2" => std::arch::is_x86_feature_detected!("bmi2"),
            "vpclmulqdq" => std::arch::is_x86_feature_detected!("vpclmulqdq"),
            "gfni" => std::arch::is_x86_feature_detected!("gfni"),
            "avx512f" => std::arch::is_x86_feature_detected!("avx512f"),
            "avx512bw" => std::arch::is_x86_feature_detected!("avx512bw"),
            "avx512vbmi" => std::arch::is_x86_feature_detected!("avx512vbmi"),
            _ => false,
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn in_build(feature: &str) -> bool {
        match feature {
            "avx2" => cfg!(target_feature = "avx2"),
            "pclmulqdq" => cfg!(target_feature = "pclmulqdq"),
            "bmi2" => cfg!(target_feature = "bmi2"),
            "vpclmulqdq" => cfg!(target_feature = "vpclmulqdq"),
            "gfni" => cfg!(target_feature = "gfni"),
            "avx512f" => cfg!(target_feature = "avx512f"),
            "avx512bw" => cfg!(target_feature = "avx512bw"),
            "avx512vbmi" => cfg!(target_feature = "avx512vbmi"),
            _ => false,
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn on_cpu(feature: &str) -> bool {
        match feature {
            "aes" => std::arch::is_aarch64_feature_detected!("aes"),
            "sha3" => std::arch::is_aarch64_feature_detected!("sha3"),
            _ => false,
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn in_build(feature: &str) -> bool {
        match feature {
            "aes" => cfg!(target_feature = "aes"),
            "sha3" => cfg!(target_feature = "sha3"),
            _ => false,
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn on_cpu(_: &str) -> bool {
        false
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn in_build(_: &str) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
