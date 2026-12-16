//! Aggregate leanXMSS and leanSPHINCS signatures and earlier proofs with leanVM. Create a [`Prover`] once, then
//! pass independent nodes to [`Prover::prove`] in batches. Each node produces its own result.
//!
//! The process can claim the prover pool only once. Tests in the same binary that need a prover must share a
//! handle. Call `prove` from one thread at a time. Dispatching work from inside the prover's own pool can panic.
//!
//! The caller chooses the cores. On Linux the handle requests that CPU mask during setup and proving, then attempts
//! to restore the calling thread's previous mask.
//!
//! ```no_run
//! use shimvm::{AggregateClaims, AggregateProof, Config, Node, Prover, lean_xmss};
//!
//! fn aggregate(
//!     prover: &mut Prover,
//!     signatures: Vec<(lean_xmss::LeanXmssPublicKey, lean_xmss::Message, lean_xmss::LeanXmssSignature)>,
//! ) -> Option<(AggregateClaims, AggregateProof)> {
//!     // The default configuration allows rates 1 and 2. Rate 2 takes longer to prove but produces a smaller proof.
//!     let rate = 2;
//!     let node = Node { lean_xmss: signatures, ..Node::default() };
//!     prover.prove(vec![node], rate).pop()?.ok()
//! }
//!
//! let mut prover = Prover::new(Config::default(), &[2, 3, 4, 5]).expect("the prover starts");
//! # let signatures = vec![];
//! if let Some((claims, proof)) = aggregate(&mut prover, signatures) {
//!     assert!(proof.verify(&claims));
//! }
//! ```

use serde::Deserialize;
use shimvm_api::__private::{self, NodeShape, Widened};

pub use lean_vm::{
    AggregateClaims, AggregateProof, LeanSphincsClaim, LeanXmssClaim, MAX_LOG_INV_RATE, MAX_RECURSIONS,
    MIN_LOG_INV_RATE, PROTOCOL_VERSION, lean_sphincs, lean_vrf, lean_xmss,
};
pub use shimvm_api::{Implementation, Limits, NewError, ProveError};

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use lean_vm::{AggregateError, OutputClaims};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};

mod warm_up;

const _: () = assert!(shimvm_api::PROTOCOL_VERSION == lean_vm::PROTOCOL_VERSION);

/// Short commit ID of leanVM's `bindings-v0.24.0` tag.
const LEANVM: &str = "8b49ee6b7";

/// Use `Config::default()` or deserialize the prover settings from a table. Omitted fields take their defaults, and
/// unknown fields cause a deserialization error.
///
/// - `allowed_rates` gives the inclusive lower and upper rates. Both must lie between [`MIN_LOG_INV_RATE`] and
///   [`MAX_LOG_INV_RATE`]. The default is `[1, 2]`.
/// - `leaf_cap` limits the total number of raw signatures per node. By default there is no cap.
/// - `fan_in` limits the number of child proofs per node. It defaults to [`MAX_RECURSIONS`].
/// - `low_memory` defaults to `false`. Set it to `true` to lower the threshold for retaining a proof's first
///   codeword from 4 GiB to 1 GiB. Recomputing rows instead of retaining them can reduce peak memory use at the
///   cost of slower proving. leanVM ignores this setting on macOS with Apple silicon.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    allowed_rates: [usize; 2],
    leaf_cap: Option<usize>,
    fan_in: usize,
    low_memory: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allowed_rates: [1, 2],
            leaf_cap: None,
            fan_in: MAX_RECURSIONS,
            low_memory: false,
        }
    }
}

/// Inputs for one proof in an aggregation tree. A leaf contains raw signatures with their public keys and messages.
/// A merge contains one or more child proofs paired with their claims and can also contain raw signatures.
/// For each signature scheme, the new proof covers every distinct (public key, message) pair from both sources.
#[derive(Clone, Debug, Default)]
pub struct Node {
    pub lean_xmss: Vec<(LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature)>,
    pub lean_sphincs: Vec<(LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature)>,
    pub children: Vec<(AggregateClaims, AggregateProof)>,
}

/// A handle to the process-wide leanVM prover pool.
#[derive(Debug)]
pub struct Prover {
    limits: Limits,
    implementation: Implementation,
    cores: Vec<usize>,
    warned: bool,
}

const _: () = {
    const fn send<T: Send>() {}
    send::<Prover>()
};

impl Prover {
    /// Starts a pool with one thread per entry in `cores`. Before returning, the prover builds and verifies a leaf
    /// proof over three signatures and a merge proof over that leaf. Warm-up uses the highest allowed rate and a
    /// fixed shape, independent of the limits on submitted nodes.
    ///
    /// # Errors
    /// Invalid settings, an unavailable CPU tier or a refused CPU mask leave the claim available for a retry. Once
    /// the process claims the handle, a setup panic or warm-up failure requires a restart. A subsequent attempt
    /// with valid settings returns [`NewError::HandleExists`].
    pub fn new(config: Config, cores: &[usize]) -> Result<Self, NewError> {
        let limits = __private::limits(
            config.allowed_rates,
            config.leaf_cap,
            config.fan_in,
            MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE,
            MAX_RECURSIONS,
        )?;
        __private::validate_cores(cores)?;
        check_tier()?;
        let _wide = Widened::new(cores).map_err(NewError::CoresRefused)?;
        __private::claim()?;
        // Keep the mask in place through setup so all pool workers inherit it when they start.
        lean_vm::setup(cores.len());
        lean_vm::set_low_memory(config.low_memory);
        warm_up::run(*limits.rates.end())?;
        let implementation = __private::implementation(
            "experimental",
            format!("{:?}", experimental_dispatch::tier()),
            env!("CARGO_PKG_VERSION"),
            LEANVM,
        );
        Ok(Self {
            limits,
            implementation,
            cores: cores.to_vec(),
            warned: false,
        })
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn implementation(&self) -> &Implementation {
        &self.implementation
    }

    /// Proves a batch at `log_inv_rate` and returns one result per input node, in order. A rate outside
    /// [`Limits::rates`] rejects the whole batch. A size limit applies only to the node that exceeds it.
    pub fn prove(
        &mut self,
        nodes: Vec<Node>,
        log_inv_rate: usize,
    ) -> Vec<Result<(AggregateClaims, AggregateProof), ProveError>> {
        if let Err(error) = __private::check_rate(&self.limits, log_inv_rate) {
            return nodes.iter().map(|_| Err(error.clone())).collect();
        }
        let _wide = match Widened::new(&self.cores) {
            Ok(wide) => Some(wide),
            Err(error) => {
                if !std::mem::replace(&mut self.warned, true) {
                    tracing::warn!(%error, cores = ?self.cores, "proving without widening the CPU mask to the core set");
                }
                None
            }
        };
        nodes
            .into_iter()
            .map(|node| prove_node(&self.limits, node, log_inv_rate))
            .collect()
    }
}

fn prove_node(limits: &Limits, node: Node, rate: usize) -> Result<(AggregateClaims, AggregateProof), ProveError> {
    let shape = NodeShape {
        lean_xmss: node.lean_xmss.len(),
        lean_sphincs: node.lean_sphincs.len(),
        children: node.children.len(),
    };
    __private::check_node(limits, shape)?;
    lean_vm::aggregate(
        &node.children,
        node.lean_xmss,
        node.lean_sphincs,
        None,
        OutputClaims::All,
        rate,
    )
    .map_err(refusal)
}

fn refusal(error: AggregateError) -> ProveError {
    match error {
        AggregateError::InvalidInput(reason) => ProveError::InvalidInput(reason.to_owned()),
        AggregateError::InvalidSignature => ProveError::InvalidSignature,
        AggregateError::InvalidChild => ProveError::InvalidChild,
        AggregateError::ProvingFailed => ProveError::ProvingFailed,
    }
}

/// Check the override against leanVM's own list before setup can panic on an unavailable tier. The list comes from
/// the upstream doc-hidden function `experimental_dispatch::__tiers_here`.
fn check_tier() -> Result<(), NewError> {
    match std::env::var("LEANVM_TIER") {
        Ok(name) if !name.is_empty() => {
            let available: Vec<String> = experimental_dispatch::__tiers_here()
                .iter()
                .map(|tier| format!("{tier:?}"))
                .collect();
            if available.contains(&name) {
                Ok(())
            } else {
                Err(NewError::UnknownTier { name, available })
            }
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
