//! Warm up both proving paths with a leaf over two leanXMSS signatures and one leanSPHINCS signature, followed by a
//! merge over that leaf. Embedding the signatures avoids building leanXMSS key trees at startup.

use crate::{AggregateClaims, AggregateProof, NewError, OutputClaims, lean_sphincs, lean_xmss};
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};

/// Each entry stores the public key, message and signature, in that order. The two leanXMSS entries come first.
const FIXTURE: &[u8] = include_bytes!("warm_up.bin");

pub(crate) type Xmss = (LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature);
pub(crate) type Sphincs = (LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature);

pub(crate) fn inputs() -> (Vec<Xmss>, Vec<Sphincs>) {
    let mut rest = FIXTURE;
    let mut take = |len: usize| {
        let (head, tail) = rest.split_at(len);
        rest = tail;
        head
    };
    let xmss = (0..2)
        .map(|_| {
            let key = LeanXmssPublicKey::from_bytes(take(lean_xmss::PUB_KEY_SIZE).try_into().unwrap());
            let message = take(lean_xmss::MESSAGE_LEN).try_into().unwrap();
            let signature = LeanXmssSignature::from_bytes(take(lean_xmss::SIG_SIZE).try_into().unwrap());
            (key, message, signature)
        })
        .collect();
    let key = LeanSphincsPublicKey::from_bytes(take(lean_sphincs::PUB_KEY_SIZE).try_into().unwrap());
    let message = take(lean_sphincs::MESSAGE_LEN).try_into().unwrap();
    let signature = LeanSphincsSignature::from_bytes(take(lean_sphincs::SIG_SIZE).try_into().unwrap());
    assert!(rest.is_empty(), "the warm-up fixture is longer than its triples");
    (xmss, vec![(key, message, signature)])
}

pub(crate) fn run(rate: usize) -> Result<(), NewError> {
    let (xmss, sphincs) = inputs();
    let leaf = prove("leaf", &[], xmss, sphincs, rate)?;
    prove("merge", &[leaf], vec![], vec![], rate)?;
    Ok(())
}

fn prove(
    what: &str,
    children: &[(AggregateClaims, AggregateProof)],
    xmss: Vec<Xmss>,
    sphincs: Vec<Sphincs>,
    rate: usize,
) -> Result<(AggregateClaims, AggregateProof), NewError> {
    let (claims, proof) = lean_vm::aggregate(children, xmss, sphincs, None, OutputClaims::All, rate)
        .map_err(|error| NewError::WarmUp(format!("the {what}: {error}")))?;
    if !proof.verify(&claims) {
        return Err(NewError::WarmUp(format!("the {what}'s proof does not verify")));
    }
    Ok((claims, proof))
}

/// Regenerates the fixture from published test seeds. Use these keys only for the fixture.
#[cfg(test)]
pub(crate) mod fixture {
    use super::{lean_sphincs, lean_xmss};

    const LEAN_XMSS_SEED: lean_xmss::SecretKey = *b"shimvm warm-up leanXMSS key seed";
    /// The key covers only the leaves it signs, so building it hashes two one-time keys rather than the whole tree.
    /// The range also fixes the public key.
    const LEAN_XMSS_LEAVES: std::ops::RangeInclusive<lean_xmss::LeafIndex> = 0..=1;
    const LEAN_XMSS_MESSAGES: [lean_xmss::Message; 2] = [[1; lean_xmss::MESSAGE_LEN], [2; lean_xmss::MESSAGE_LEN]];
    const LEAN_SPHINCS_SEED: lean_sphincs::SecretKey = *b"shimvm warm-up leanSPHINCS seed!";
    const LEAN_SPHINCS_MESSAGE: lean_sphincs::Message = [3; lean_sphincs::MESSAGE_LEN];

    /// Both signature schemes are deterministic, so the same seeds, leaf range and messages reproduce the embedded
    /// bytes.
    pub(crate) fn regenerate() -> Vec<u8> {
        let mut out = Vec::new();
        let secret_key = lean_xmss::LeanXmssExpandedSecretKey::pruned(&LEAN_XMSS_SEED, LEAN_XMSS_LEAVES).unwrap();
        let public_key = secret_key.public_key();
        for (leaf, message) in LEAN_XMSS_LEAVES.zip(LEAN_XMSS_MESSAGES) {
            out.extend(public_key.to_bytes());
            out.extend(message);
            out.extend(lean_xmss::sign(&secret_key, &message, leaf).to_bytes());
        }
        out.extend(lean_sphincs::key_gen(&LEAN_SPHINCS_SEED).to_bytes());
        out.extend(LEAN_SPHINCS_MESSAGE);
        out.extend(lean_sphincs::sign(&LEAN_SPHINCS_SEED, &LEAN_SPHINCS_MESSAGE).to_bytes());
        out
    }
}
