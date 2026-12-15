//! Exercise setup, batch proving and handle drop in one test because the process can claim the prover only once.
//! CPU affinity checks require Linux and at least two allowed CPUs.

use shimvm::{
    AggregateClaims, AggregateProof, Config, LeanXmssClaim, MAX_RECURSIONS, NewError, Node, ProveError, Prover,
    lean_sphincs, lean_xmss,
};
use shimvm_api::__private::{CORE_LIMIT, Widened, current_cores};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Parses the kernel's CPU list syntax, including ranges such as `0-7,16-23`.
fn cpu_list(list: &str) -> BTreeSet<usize> {
    list.trim()
        .split(',')
        .flat_map(|part| {
            let (low, high) = part.split_once('-').unwrap_or((part, part));
            low.parse().unwrap()..=high.parse().unwrap()
        })
        .collect()
}

fn status_field(status: &str, field: &str) -> String {
    let line = status.lines().find_map(|line| line.strip_prefix(field));
    line.unwrap_or_else(|| panic!("no {field} in {status}"))
        .trim()
        .to_owned()
}

fn thread_cpus() -> BTreeSet<usize> {
    current_cores().unwrap().into_iter().collect()
}

/// A thread can exit before its procfs status is read. Treat an unreadable status as a missed sample.
fn task_cpus(status: &std::path::Path) -> Option<BTreeSet<usize>> {
    let status = std::fs::read_to_string(status).ok()?;
    Some(cpu_list(&status_field(&status, "Cpus_allowed_list:")))
}

/// Pool workers appear in procfs under the names `parallel-{id}`.
fn pool_workers() -> Vec<BTreeSet<usize>> {
    let mut workers = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        let path = task.unwrap().path().join("status");
        let Ok(status) = std::fs::read_to_string(&path) else {
            continue;
        };
        if status_field(&status, "Name:").starts_with("parallel-") {
            workers.push(cpu_list(&status_field(&status, "Cpus_allowed_list:")));
        }
    }
    workers
}

/// Samples the proving thread's CPU mask from a separate thread so the test can observe it before `prove` returns.
struct Watcher {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<bool>>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // Drop can run during unwinding. Propagating a second panic here would abort the process.
            let _ = thread.join();
        }
    }
}

impl Watcher {
    fn start(cores: BTreeSet<usize>) -> Self {
        // Resolve the link here so the watcher samples the proving thread rather than itself.
        let task = std::fs::read_link("/proc/thread-self").unwrap();
        let status = std::path::Path::new("/proc").join(task).join("status");
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut seen = false;
            while !stopped.load(Ordering::Relaxed) {
                seen |= task_cpus(&status).as_ref() == Some(&cores);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            seen
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    fn saw_cores(mut self) -> bool {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

/// An ID above the highest possible CPU lets the kernel narrow a mask without adding a CPU outside the test's
/// allocation.
fn missing_cpu() -> usize {
    let possible = cpu_list(&std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap());
    possible.last().unwrap() + 1
}

/// Reads the Git revision of `lean_vm` from the workspace lockfile.
fn locked_leanvm() -> String {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
    let package = lock
        .split("[[package]]")
        .find(|package| package.contains("\nname = \"lean_vm\"\n"));
    let source = status_field(package.expect("lean_vm in Cargo.lock"), "source = ");
    source.trim_matches('"').rsplit_once('#').unwrap().1.to_owned()
}

type Xmss = (
    lean_xmss::LeanXmssPublicKey,
    lean_xmss::Message,
    lean_xmss::LeanXmssSignature,
);
type Sphincs = (
    lean_sphincs::LeanSphincsPublicKey,
    lean_sphincs::Message,
    lean_sphincs::LeanSphincsSignature,
);

/// Use distinct messages and leaves with one leanXMSS key so the results can be distinguished by their claims. The
/// key covers only the leaves it signs, which keeps key generation short.
fn signatures() -> ([Xmss; 4], Sphincs) {
    let secret_key = lean_xmss::LeanXmssExpandedSecretKey::pruned(&[7; lean_xmss::SECRET_KEY_LEN], 0..=3).unwrap();
    let public_key = secret_key.public_key();
    let xmss = [0, 1, 2, 3].map(|leaf| {
        let message = [10 + leaf as u8; lean_xmss::MESSAGE_LEN];
        (public_key, message, lean_xmss::sign(&secret_key, &message, leaf))
    });
    let seed = [8; lean_sphincs::SECRET_KEY_LEN];
    let message = [20; lean_sphincs::MESSAGE_LEN];
    (
        xmss,
        (
            lean_sphincs::key_gen(&seed),
            message,
            lean_sphincs::sign(&seed, &message),
        ),
    )
}

/// Derive the expected leanXMSS claims from the raw inputs and child claims, in canonical order.
fn expected_claims(xmss: &[&Xmss], children: &[&AggregateClaims]) -> AggregateClaims {
    let mut lean_xmss: Vec<LeanXmssClaim> = xmss.iter().map(|(key, message, _)| (*key, *message)).collect();
    lean_xmss.extend(children.iter().flat_map(|child| child.lean_xmss.iter().copied()));
    lean_xmss.sort();
    lean_xmss.dedup();
    AggregateClaims {
        lean_xmss,
        ..AggregateClaims::default()
    }
}

fn config(table: &str) -> Config {
    toml::from_str(table).unwrap()
}

fn refused(config: Config, cores: &[usize]) -> NewError {
    Prover::new(config, cores).expect_err("an invalid handle is refused")
}

fn xmss_node(signatures: &[&Xmss]) -> Node {
    Node {
        lean_xmss: signatures.iter().map(|&signature| signature.clone()).collect(),
        ..Node::default()
    }
}

fn proven(result: Option<Result<(AggregateClaims, AggregateProof), ProveError>>) -> (AggregateClaims, AggregateProof) {
    let (claims, proof) = result.expect("one result per node").expect("the node proves");
    assert!(proof.verify(&claims));
    (claims, proof)
}

/// Discard an unexpected successful value before reporting the failure to avoid dumping a full proof.
fn refusal(result: Option<Result<(AggregateClaims, AggregateProof), ProveError>>) -> ProveError {
    match result.expect("one result per node") {
        Ok((claims, _)) => panic!("refused node proved: {claims:?}"),
        Err(error) => error,
    }
}

#[test]
fn one_handle_for_the_process() {
    // Start on the last allowed CPU so a restore to the first CPU would fail the check.
    let cores: Vec<usize> = if cfg!(target_os = "linux") {
        current_cores().unwrap()
    } else {
        (0..std::thread::available_parallelism().map_or(1, |n| n.get())).collect()
    };
    let masks = cfg!(target_os = "linux") && cores.len() >= 2;
    if !masks {
        assert!(
            std::env::var_os("SHIMVM_TEST_REQUIRE_AFFINITY").is_none(),
            "the CPU-mask checks are required: Linux and two allowed CPUs needed, have {cores:?}"
        );
        eprintln!("skipped the CPU-mask checks: they need Linux and two allowed CPUs, have {cores:?}");
    }
    let cores = &cores[..];
    let core_set: BTreeSet<usize> = cores.iter().copied().collect();
    let start = *cores.last().unwrap();
    let _pin = masks.then(|| Widened::new(&[start]).unwrap());
    let pinned = BTreeSet::from([start]);
    let assert_pinned = || {
        if masks {
            assert_eq!(thread_cpus(), pinned);
        }
    };
    assert_pinned();

    // Try invalid settings first. A later successful setup checks that none of these refusals spent the claim.
    for (table, rate) in [("allowed_rates = [0, 2]", 0), ("allowed_rates = [1, 5]", 5)] {
        assert!(
            matches!(refused(config(table), cores), NewError::RateOutOfRange { rate: r, .. } if r == rate),
            "{table}"
        );
    }
    assert!(matches!(
        refused(config("allowed_rates = [2, 1]"), cores),
        NewError::EmptyRates { low: 2, high: 1 }
    ));
    assert!(matches!(
        refused(config("fan_in = 0"), cores),
        NewError::InvalidFanIn { fan_in: 0, .. }
    ));
    let too_many = MAX_RECURSIONS + 1;
    assert!(matches!(
        refused(config(&format!("fan_in = {too_many}")), cores),
        NewError::InvalidFanIn { fan_in, .. } if fan_in == too_many
    ));
    assert!(matches!(refused(Config::default(), &[]), NewError::NoCores));
    let twice = [cores[0], cores[0]];
    assert!(matches!(refused(Config::default(), &twice), NewError::DuplicateCore(core) if core == cores[0]));
    if cfg!(target_os = "linux") {
        let beyond = [cores[0], CORE_LIMIT];
        assert!(
            matches!(refused(Config::default(), &beyond), NewError::CoreOutOfRange { core, .. } if core == CORE_LIMIT)
        );
    }
    // A mask containing a usable CPU and an impossible one can succeed at the syscall but fail the read-back.
    if masks {
        let missing = missing_cpu();
        if missing < CORE_LIMIT {
            assert!(matches!(
                refused(Config::default(), &[cores[0], missing]),
                NewError::CoresRefused(_)
            ));
        } else {
            eprintln!("skipped the narrowed core set: every CPU id below {CORE_LIMIT} exists");
        }
        assert_pinned();
        assert!(pool_workers().is_empty(), "a refused handle started the pool");
    }

    let mut prover = Prover::new(config("leaf_cap = 2\nfan_in = 1"), cores).unwrap();
    assert_eq!(prover.limits().rates, 1..=2);
    assert_eq!(prover.limits().leaf_cap, Some(2));
    assert_eq!(prover.limits().fan_in, 1);
    assert_pinned();
    // The calling thread is worker zero. Only the other pool workers have their own threads.
    if masks {
        let workers = pool_workers();
        assert_eq!(workers.len(), cores.len() - 1, "pool workers {workers:?}");
        for worker in &workers {
            assert_eq!(worker, &core_set);
        }
    }
    let implementation = prover.implementation();
    assert!(implementation.leanvm.len() >= 7);
    assert!(locked_leanvm().starts_with(implementation.leanvm), "{implementation:?}");
    if std::env::var_os("SHIMVM_TEST_EXPECT_TIERED").is_some() {
        assert_ne!(implementation.tier, "base", "{implementation:?}");
    }
    assert!(matches!(refused(Config::default(), cores), NewError::HandleExists));

    let ([s0, s1, s2, s3], sphincs) = signatures();
    // Submit the same leaf at both rates to isolate the reason for refusal.
    let leaf_a = xmss_node(&[&s0]);
    let refusals: Vec<_> = prover
        .prove(vec![leaf_a.clone()], 3)
        .into_iter()
        .map(|result| result.map(|_| ()))
        .collect();
    assert_eq!(
        refusals,
        [Err(ProveError::RateNotAllowed {
            rate: 3,
            allowed: 1..=2
        })]
    );
    let mut results = prover.prove(vec![leaf_a], 2).into_iter();
    let child = proven(results.next());
    assert!(results.next().is_none());
    assert_eq!(child.0, expected_claims(&[&s0], &[]));
    assert_pinned();

    let mut oversize = xmss_node(&[&s0, &s1]);
    oversize.lean_sphincs.push(sphincs.clone());
    let wide = Node {
        children: vec![child.clone(), child.clone()],
        ..Node::default()
    };
    let wrong_message = Node {
        lean_xmss: vec![(s2.0, s1.1, s2.2.clone())],
        ..Node::default()
    };
    let mut merge = xmss_node(&[&s2]);
    merge.children.push(child.clone());
    let mut pair = xmss_node(&[&s3]);
    pair.lean_sphincs.push(sphincs.clone());
    let batch = vec![xmss_node(&[&s1]), oversize, wide, wrong_message, merge, pair];
    let watcher = masks.then(|| Watcher::start(core_set.clone()));
    let mut results = prover.prove(batch, 2).into_iter();
    if let Some(watcher) = watcher {
        assert!(watcher.saw_cores(), "the proving thread never ran on the core set");
    }
    let leaf_b = proven(results.next());
    assert_eq!(
        refusal(results.next()),
        ProveError::NodeTooLarge {
            signatures: 3,
            children: 0
        }
    );
    assert_eq!(
        refusal(results.next()),
        ProveError::NodeTooLarge {
            signatures: 0,
            children: 2
        }
    );
    assert_eq!(refusal(results.next()), ProveError::InvalidSignature);
    let merged = proven(results.next());
    let pair = proven(results.next());
    assert!(results.next().is_none());
    assert_eq!(leaf_b.0, expected_claims(&[&s1], &[]));
    assert_eq!(merged.0, expected_claims(&[&s2], &[&child.0]));
    let mut expected_pair = expected_claims(&[&s3], &[]);
    expected_pair.lean_sphincs.push((sphincs.0, sphincs.1));
    assert_eq!(pair.0, expected_pair);
    assert!(!leaf_b.1.verify(&merged.0));
    assert!(!merged.1.verify(&pair.0));
    assert!(!pair.1.verify(&leaf_b.0));
    assert_pinned();

    // Dropping a successful handle must leave the process-wide claim in place.
    drop(prover);
    assert!(matches!(refused(Config::default(), cores), NewError::HandleExists));
}
