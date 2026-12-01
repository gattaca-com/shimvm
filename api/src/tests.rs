#[cfg(target_os = "linux")]
use crate::__private::CORE_LIMIT;
use crate::__private::{NodeShape, check_node, check_rate, claim, limits, validate_cores};
use crate::{Limits, NewError, ProveError};

fn shape(lean_xmss: usize, lean_sphincs: usize, children: usize) -> NodeShape {
    NodeShape {
        lean_xmss,
        lean_sphincs,
        children,
    }
}

#[test]
fn rate_check_is_exact_at_the_bounds() {
    let limits = Limits {
        leaf_cap: None,
        fan_in: 1,
        rates: 2..=3,
    };
    assert_eq!(check_rate(&limits, 2), Ok(()));
    assert_eq!(check_rate(&limits, 3), Ok(()));
    for rate in [1, 4] {
        assert_eq!(
            check_rate(&limits, rate),
            Err(ProveError::RateNotAllowed { rate, allowed: 2..=3 })
        );
    }
}

#[test]
fn node_check_is_exact_at_the_bounds() {
    let capped = Limits {
        leaf_cap: Some(3),
        fan_in: 4,
        rates: 1..=1,
    };
    assert_eq!(check_node(&capped, shape(2, 1, 4)), Ok(()));
    assert_eq!(
        check_node(&capped, shape(2, 2, 0)),
        Err(ProveError::NodeTooLarge {
            signatures: 4,
            children: 0
        })
    );
    assert_eq!(
        check_node(&capped, shape(0, 0, 5)),
        Err(ProveError::NodeTooLarge {
            signatures: 0,
            children: 5
        })
    );
    let uncapped = Limits {
        leaf_cap: None,
        ..capped
    };
    assert_eq!(check_node(&uncapped, shape(usize::MAX / 2, usize::MAX / 2, 4)), Ok(()));
}

#[test]
fn limits_accept_the_bounds_and_refuse_past_them() {
    assert_eq!(
        limits([1, 4], Some(7), 16, 1..=4, 16).unwrap(),
        Limits {
            leaf_cap: Some(7),
            fan_in: 16,
            rates: 1..=4
        }
    );
    assert!(matches!(limits([3, 3], None, 1, 1..=4, 16), Ok(Limits { rates, .. }) if rates == (3..=3)));
    assert!(matches!(
        limits([2, 1], None, 1, 1..=4, 16),
        Err(NewError::EmptyRates { low: 2, high: 1 })
    ));
    assert!(matches!(
        limits([0, 2], None, 1, 1..=4, 16),
        Err(NewError::RateOutOfRange { rate: 0, .. })
    ));
    assert!(matches!(
        limits([1, 5], None, 1, 1..=4, 16),
        Err(NewError::RateOutOfRange { rate: 5, .. })
    ));
    assert!(matches!(
        limits([1, 2], None, 0, 1..=4, 16),
        Err(NewError::InvalidFanIn { fan_in: 0, max: 16 })
    ));
    assert!(matches!(
        limits([1, 2], None, 17, 1..=4, 16),
        Err(NewError::InvalidFanIn { fan_in: 17, max: 16 })
    ));
}

#[test]
fn core_sets_are_validated() {
    assert!(validate_cores(&[0, 3, 1]).is_ok());
    assert!(matches!(validate_cores(&[]), Err(NewError::NoCores)));
    assert!(matches!(validate_cores(&[1, 2, 1]), Err(NewError::DuplicateCore(1))));
    #[cfg(target_os = "linux")]
    {
        assert!(validate_cores(&[CORE_LIMIT - 1]).is_ok());
        assert!(matches!(
            validate_cores(&[0, CORE_LIMIT]),
            Err(NewError::CoreOutOfRange { core, .. }) if core == CORE_LIMIT
        ));
    }
}

#[test]
fn claim_is_taken_once_for_good() {
    assert!(claim().is_ok());
    assert!(matches!(claim(), Err(NewError::HandleExists)));
    assert!(matches!(claim(), Err(NewError::HandleExists)));
}

#[cfg(target_os = "linux")]
mod affinity {
    use crate::__private::{Widened, current_cores};

    fn current() -> Vec<usize> {
        current_cores().unwrap()
    }

    /// An ID above the highest possible CPU lets the test request a mask the kernel will narrow.
    fn missing_cpu() -> usize {
        let possible = std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap();
        let last = possible
            .trim()
            .rsplit([',', '-'])
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        last + 1
    }

    /// Pin to the last allowed CPU so that restoring the first one by mistake is observable. The test needs a
    /// second CPU to widen the mask.
    fn pinned() -> Option<(Widened, usize, usize)> {
        let allowed = current();
        if allowed.len() < 2 {
            assert!(
                std::env::var_os("SHIMVM_TEST_REQUIRE_AFFINITY").is_none(),
                "the affinity tests are required: two CPUs needed, have {allowed:?}"
            );
            eprintln!("skipped: the affinity tests need two allowed CPUs, have {allowed:?}");
            return None;
        }
        let (start, other) = (allowed[allowed.len() - 1], allowed[0]);
        Some((Widened::new(&[start]).unwrap(), start, other))
    }

    #[test]
    fn widening_sets_then_restores_the_mask() {
        let Some((_pin, start, other)) = pinned() else {
            return;
        };
        assert_eq!(current(), [start]);
        {
            let _wide = Widened::new(&[other, start]).unwrap();
            assert_eq!(current(), [start.min(other), start.max(other)]);
        }
        assert_eq!(current(), [start]);
    }

    #[test]
    fn widening_restores_the_mask_on_a_panic() {
        let Some((_pin, start, other)) = pinned() else {
            return;
        };
        let unwound = std::panic::catch_unwind(|| {
            let _wide = Widened::new(&[other, start]).unwrap();
            panic!("inside the widened scope");
        });
        assert!(unwound.is_err());
        assert_eq!(current(), [start]);
    }

    #[test]
    fn narrowed_set_fails_and_leaves_the_mask() {
        let Some((_pin, start, other)) = pinned() else {
            return;
        };
        let missing = missing_cpu();
        if missing >= libc::CPU_SETSIZE as usize {
            eprintln!("every CPU id exists: nothing to narrow");
            return;
        }
        assert!(Widened::new(&[other, missing]).is_err());
        assert_eq!(current(), [start]);
    }
}
