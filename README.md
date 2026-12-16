# shimvm

`shimvm` uses leanVM to combine leanXMSS signatures, leanSPHINCS signatures and earlier proofs into a single recursive proof. A batch can contain several independent nodes. Each successful node yields a proof covering its own inputs.

`shimvm` re-exports the types for proof protocol version 9 from [leanVM at `bindings-v0.24.0`](https://github.com/leanEthereum/leanVM/tree/bindings-v0.24.0). Import types such as `shimvm::AggregateProof` and `shimvm::lean_xmss::LeanXmssPublicKey` directly from `shimvm`.

## Generating keys and signing

Both schemes run `key_gen` and `sign` on the calling thread. For leanXMSS, `key_gen` hashes all 2³² one-time keys in one pass. You cannot pause and resume it. To avoid repeating that work, save the cache with `LeanXmssExpandedSecretKey::cache_to_bytes`. To restore the key, pass the seed, an independently authenticated public key and the cache to `from_cache_bytes`.

For tests and custom setups, `LeanXmssExpandedSecretKey::pruned` hashes only the leaves in the range you supply. Restricting the range changes the public key even with the same seed. Signing outside the range panics. Never sign two different messages with the same key and leaf index.

For leanSPHINCS, keep count of signing requests and limit each key to `lean_sphincs::SIGNATURE_LIMIT` requests. Signing is stateless.

## Proving a batch

Each `Node` describes one proof in an aggregation tree. A leaf takes raw signatures. A merge takes one or more earlier proofs as children and can also take raw signatures. The example puts all its leanXMSS signatures in one leaf, proves it at rate 2 and verifies the proof against the returned claims.

```rust
use shimvm::{Config, Node, Prover};

// Choose which CPUs the prover may use. The pool uses one thread per CPU ID.
let mut prover = Prover::new(Config::default(), &[2, 3, 4, 5])?;
// The default configuration allows rates 1 and 2. Rate 2 takes longer to prove but produces a smaller proof.
let rate = 2;
let node = Node { lean_xmss: signatures, ..Node::default() };
let (claims, proof) = prover.prove(vec![node], rate).remove(0)?;
assert!(proof.verify(&claims));
```

For several independent proofs, submit one node per aggregate in the same batch. For example, if each committee needs its own proof, put each committee's signatures in a separate node. All nodes use the same rate, and `prove` returns one result per node in input order.

Check `prover.limits()` for the allowed rates and node sizes. A rate outside the configured range rejects the whole batch. An oversized or invalid node gets its own error, and the prover continues with the remaining nodes. For logging and metrics, `implementation()` reports the prover, CPU tier, CPU features and build versions.

## Extending or merging proofs

To add signatures to an earlier aggregate, pass its `(claims, proof)` pair as a child and put the new signatures in the same node. That pair is all the merge needs from the earlier aggregate. The earlier proof remains valid for its original claims.

```rust
// earlier has type (AggregateClaims, AggregateProof).
let node = Node { lean_xmss: new_signatures, children: vec![earlier], ..Node::default() };
let (claims, proof) = prover.prove(vec![node], rate).remove(0)?;
assert!(proof.verify(&claims));
```

For each signature scheme, the new proof covers the union of the children's signature claims and those from the new signatures. Each distinct `(public key, message)` pair appears once. If children carry data-availability commitments, the parent publishes the first such commitment in child order.

To combine existing proofs without adding signatures, put their `(claims, proof)` pairs in `children` and leave both signature vectors empty. Each parent needs its own children to be ready. Independent parents can share a batch.

The handle's `fan_in` limits the number of children, and its `leaf_cap` counts only raw signatures submitted directly in the node. The rate passed to `prove` applies to the parent. Children proved at a rate within `limits().rates` are always accepted.

When proving the parent, leanVM verifies each child against its supplied claims inside the recursive proof. To check a child received from elsewhere before spending time on a merge, call `child_proof.verify(&expected_claims)` yourself.

During merge preparation, the parent gets `ProveError::InvalidChild` if any of these checks fail.

- Each list of signature claims must be strictly sorted.
- The deferred value in the child proof must match the value leanVM recomputes from the proof's evaluation point.
- leanVM must be able to replay the proof and use its shape for recursive verification.

If the child passes these checks but fails verification while leanVM proves the parent, the parent gets `ProveError::ProvingFailed`.

## Configuration

Deserialize `Config` from a table such as `[prover]` in TOML, or use `Config::default()`. All fields are optional. Unknown fields cause a deserialization error.

| Field | Default | Meaning |
|---|---|---|
| `allowed_rates` | `[1, 2]` | Lowest and highest permitted `log_inv_rate`, inclusive. Both must be within `1..=4`. |
| `leaf_cap` | No cap | Maximum number of raw leanXMSS and leanSPHINCS signatures combined per node. |
| `fan_in` | `MAX_RECURSIONS` (16) | Maximum number of child proofs per node. |
| `low_memory` | `false` | Set to `true` to lower the threshold for retaining a proof's first codeword from 4 GiB to 1 GiB. Recomputing rows instead of retaining them can reduce peak memory use at the cost of slower proving. leanVM ignores this setting on macOS with Apple silicon. |

## Startup and CPU affinity

leanVM fixes its pool size at startup. A process can claim one prover handle, and the claim lasts even after the handle drops. Tests in the same binary that need a prover should share one, for example through a static mutex. Call `prove` from one thread at a time (`&mut self`). Calling it from a task in the prover's own pool can panic on nested dispatch.

`Prover::new` validates the configuration, the requested cores and any nonempty `LEANVM_TIER` override before claiming the handle. If validation fails, correct the setting and retry. Once the pool starts, the prover warms up by proving and verifying a leaf and a merge over that leaf at the highest allowed rate. A panic during pool setup or a failed warm-up requires a process restart.

On Linux, the handle sets the calling thread's CPU mask during setup so pool workers inherit the requested cores. If the kernel refuses or narrows the mask, setup fails before the handle is claimed. The handle requests the same mask during proving. If that fails, it logs a warning once per handle and continues. On leaving either call, the guard attempts to restore the thread's saved mask, even during unwinding. A failed or narrowed restore produces a warning. On other platforms, the handle leaves CPU placement to the operating system.

## Building with CPU tiers

The `cpu_tiers` feature lets one binary include leanVM code tuned for different instruction sets, including AVX2 and AVX-512 on x86-64 or AES and SHA3 on arm64. By default leanVM selects the fastest tier available to the host and build. Set `LEANVM_TIER` to select a specific available tier.

Use leanVM's `scripts/tier-rustc` as Cargo's `RUSTC_WRAPPER` for a tiered release build. This x86-64 example finds the wrapper in Cargo's leanVM checkout and builds with a portable baseline.

```sh
manifest=$(cargo metadata --locked --format-version 1 |
    grep -o '"manifest_path":"[^"]*/crates/lean_vm/Cargo.toml"' | head -n 1 | cut -d'"' -f4)
mkdir -p target
install -m 755 "${manifest%/crates/lean_vm/Cargo.toml}/scripts/tier-rustc" target/leanvm-tier-rustc
RUSTFLAGS="-C target-cpu=x86-64" RUSTC_WRAPPER=$PWD/target/leanvm-tier-rustc \
    cargo build --release --locked --features shimvm/cpu_tiers
```

leanVM's `scripts/check-tiers` inspects the compiled instructions for evidence of tier-specific code.

## Development

Run `cargo test --workspace --release`. leanVM's compiler can overflow the stack in a debug build. The integration test uses one handle throughout. Its affinity checks need Linux and at least two allowed CPUs. CI sets `SHIMVM_TEST_REQUIRE_AFFINITY=1` to require Linux and two allowed CPUs.

The warm-up signatures in `shimvm/src/warm_up.bin` come from fixed test seeds. After changing the fixture inputs, regenerate the file with `cargo test --release -p shimvm --lib write_warm_up_fixture -- --ignored`.

## Releases

Choose a version higher than every existing release tag in SemVer order. The release script recognises both stable tags and pre-release tags. For example, `v0.2.0-beta.2` precedes `v0.2.0-beta.11`, and both precede `v0.2.0`. Omit build metadata such as `+build.1`.

Pre-releases may introduce breaking API changes. CI chooses the baseline for its API check as follows.

- For successive pre-releases of the same version, CI compares against the preceding pre-release.
- For all other releases, CI compares against the latest stable release. Increase its major, minor or patch number and reset any numbers to the right to zero. If there is no stable release yet, CI skips this check.

On `main`, set the workspace version in the root `Cargo.toml` and the exact `shimvm_api` requirement in `shimvm/Cargo.toml`. Run `cargo update -w` to refresh `Cargo.lock` and commit the changes.

Configure a Git signing key and make sure your working tree is clean and local `main` matches the remote's `main`. Run `python3 .github/scripts/release.py --push-tag` for `origin` or add `--remote <remote>` to choose another remote. The script checks the locked dependency graph and version, then creates and pushes a signed, annotated tag. Verify the signature with `git verify-tag`, for example `git verify-tag v0.2.0-beta.1`.

## Licence

Gattaca licenses shimvm under the [MIT licence](LICENSE).
