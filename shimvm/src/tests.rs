use crate::warm_up::fixture::regenerate;
use crate::warm_up::inputs;
use crate::{Config, MAX_RECURSIONS, lean_sphincs, lean_xmss};

#[test]
fn empty_config_is_the_default() {
    let config: Config = toml::from_str("").unwrap();
    assert_eq!(config.allowed_rates, [1, 2]);
    assert_eq!(config.leaf_cap, None);
    assert_eq!(config.fan_in, MAX_RECURSIONS);
    assert!(
        config.low_memory,
        "an omitted low_memory keeps leanVM 0.19.2's 1 GiB codeword limit"
    );
    let default = Config::default();
    assert_eq!(
        (
            default.allowed_rates,
            default.leaf_cap,
            default.fan_in,
            default.low_memory
        ),
        (config.allowed_rates, config.leaf_cap, config.fan_in, config.low_memory)
    );
}

#[test]
fn full_config_is_read() {
    let config: Config =
        toml::from_str("allowed_rates = [2, 3]\nleaf_cap = 700\nfan_in = 8\nlow_memory = false\n").unwrap();
    assert_eq!(config.allowed_rates, [2, 3]);
    assert_eq!(config.leaf_cap, Some(700));
    assert_eq!(config.fan_in, 8);
    assert!(!config.low_memory);
}

#[test]
fn unknown_config_field_is_refused() {
    let error = toml::from_str::<Config>("allowed_rates = [1, 1]\nleaf_capp = 700\n").unwrap_err();
    assert!(error.to_string().contains("leaf_capp"), "{error}");
}

#[test]
fn warm_up_signatures_verify() {
    let (xmss, sphincs) = inputs();
    assert_eq!((xmss.len(), sphincs.len()), (2, 1));
    assert_ne!(xmss[0].1, xmss[1].1, "the leanXMSS messages differ");
    for (key, message, signature) in &xmss {
        assert!(lean_xmss::verify(key, message, signature));
    }
    for (key, message, signature) in &sphincs {
        assert!(lean_sphincs::verify(key, message, signature));
    }
}

#[test]
fn warm_up_fixture_is_what_the_seeds_sign() {
    assert!(
        regenerate() == include_bytes!("warm_up.bin"),
        "the warm-up fixture is not what its seeds sign"
    );
}

/// Run explicitly after changing the fixture inputs to replace the embedded signatures.
#[test]
#[ignore = "writes the fixture; run by hand"]
fn write_warm_up_fixture() {
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/src/warm_up.bin"), regenerate()).unwrap();
}
