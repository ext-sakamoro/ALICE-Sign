//! `SIGN_SEMANTICS_ID` (ALICE-Law G6): every pin of `SIGN_SEMANTICS_PINS` recomputed from the live
//! code, and the fold of the pins equal to the identifier. A change in what the crate computes
//! for one of these scenarios moves its pin (and the identifier), so the identifier cannot stay
//! while the bytes or verdicts move.
//!
//! `SIGN_PRINT_PINS=1 cargo test --test sign_semantics_id -- --nocapture` prints the pins after an
//! intended change; update the table first, then the identifier.

use alice_sign::semantics::{
    fold_semantics_pins, PREVIOUS_SIGN_SEMANTICS_IDS, SIGN_SEMANTICS_ID, SIGN_SEMANTICS_PINS,
};
use alice_sign::{
    hash_data, hmac_sha256, Hash, KeyError, KeyPair, MerkleTree, PublicKey, Signature,
};

fn pattern(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7) % 256) as u8)
        .collect()
}

fn sha(parts: &[u8]) -> [u8; 32] {
    hash_data(parts).0
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bytes32(s: &str) -> [u8; 32] {
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
}

fn bytes64(s: &str) -> [u8; 64] {
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
}

/// Under the key of the seed [7; 32], over "alice-sign strict": R = the identity point (small
/// order), S = k·a (tests/verify_strict.rs `SMALL_ORDER_R`). `verify` accepts it,
/// `verify_strict` refuses it.
const SMALL_ORDER_R: &str = "0100000000000000000000000000000000000000000000000000000000000000327b035e297e0853b2a3d6866fbde47f8afcea8bca3fba0e17e6df3c85e84408";

/// The verdict of `PublicKey::from_hex` as one byte.
fn key_code(hex: &str) -> u8 {
    match PublicKey::from_hex(hex) {
        Ok(_) => 0,
        Err(KeyError::NotOnCurve) => 1,
        Err(KeyError::NotCanonical) => 2,
        Err(KeyError::SmallOrder) => 3,
        Err(KeyError::Hex(_)) => 4,
    }
}

/// The public keys of the key-check scenario: an ordinary key, the identity point (small order),
/// the identity written as y = p + 1, the point y = 3 written as y = p + 3 (not small order,
/// non-canonical), the point y = 3 in its canonical form, y = 2 (not on the curve), and a hex
/// string one byte short.
const KEY_CHECKS: [&str; 7] = [
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0300000000000000000000000000000000000000000000000000000000000000",
    "0200000000000000000000000000000000000000000000000000000000000000",
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d2",
];

/// The scenarios, each written out: its pin is the SHA-256 of the bytes listed here.
fn live_pins() -> Vec<(&'static str, [u8; 32])> {
    let seeds: [[u8; 32]; 3] = [[0u8; 32], [0x42u8; 32], core::array::from_fn(|i| i as u8)];
    let messages: [Vec<u8>; 3] = [Vec::new(), b"abc".to_vec(), pattern(1000)];

    // public key || signature, for every seed and message
    let mut ed = Vec::new();
    for seed in seeds {
        let kp = KeyPair::from_seed(&seed);
        for m in &messages {
            ed.extend_from_slice(kp.public().as_bytes());
            ed.extend_from_slice(&kp.sign(m).0);
        }
    }

    // SHA-256 at the lengths around the block boundary
    let mut sha256 = Vec::new();
    for n in [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 1000] {
        sha256.extend_from_slice(&hash_data(&pattern(n)).0);
    }

    // HMAC-SHA256: keys shorter than, equal to and longer than the block
    let mut hmac = Vec::new();
    for key in [Vec::new(), b"key".to_vec(), pattern(64), pattern(100)] {
        for m in &messages {
            hmac.extend_from_slice(&hmac_sha256(&key, m));
        }
    }

    // Merkle roots of 0..=9 leaves, and whether every proof verifies (1) or not (0)
    let mut merkle = Vec::new();
    for n in 0..=9u8 {
        let leaves: Vec<Hash> = (0..n).map(|i| hash_data(&[i])).collect();
        let tree = MerkleTree::build(&leaves);
        merkle.extend_from_slice(&tree.root().0);
        for (i, leaf) in leaves.iter().enumerate() {
            let ok = tree.prove(i).is_some_and(|p| p.verify(*leaf, tree.root()));
            merkle.push(u8::from(ok));
        }
    }

    // verdicts of verify / verify_strict: a valid signature, another message, another key, and
    // a small-order R under the ordinary key (accepted by verify, refused by verify_strict)
    let kp = KeyPair::from_seed(&[7u8; 32]);
    let sig = kp.sign(b"abc");
    let other = KeyPair::from_seed(&[8u8; 32]).public();
    let so_sig = Signature(bytes64(SMALL_ORDER_R));
    let mut verdicts = Vec::new();
    for (key, msg, s) in [
        (kp.public(), &b"abc"[..], &sig),
        (kp.public(), &b"abd"[..], &sig),
        (other, &b"abc"[..], &sig),
        (kp.public(), &b"alice-sign strict"[..], &so_sig),
    ] {
        verdicts.push(u8::from(key.verify(msg, s)));
        verdicts.push(u8::from(key.verify_strict(msg, s)));
    }

    // the verdicts of the public key check (0 held, 1 not on the curve, 2 non-canonical,
    // 3 small order, 4 not 64 hex digits)
    let key_checks: Vec<u8> = KEY_CHECKS.iter().map(|k| key_code(k)).collect();

    vec![
        ("golden ed25519 public keys and signatures", sha(&ed)),
        ("golden hmac_sha256", sha(&hmac)),
        ("golden merkle roots", sha(&merkle)),
        ("golden public key checks", sha(&key_checks)),
        ("golden sha256", sha(&sha256)),
        ("golden verify verdicts", sha(&verdicts)),
    ]
}

#[test]
fn every_pin_is_recomputed_from_the_live_code_and_the_fold_is_the_identifier() {
    let live = live_pins();
    if std::env::var_os("SIGN_PRINT_PINS").is_some() {
        for (n, d) in &live {
            println!("{n} {}", hex(d));
        }
        println!("SIGN_SEMANTICS_ID {}", hex(&fold_semantics_pins(&live)));
    }
    assert_eq!(live.len(), SIGN_SEMANTICS_PINS.len(), "pins compared");
    for (l, p) in live.iter().zip(SIGN_SEMANTICS_PINS) {
        assert_eq!(l.0, p.0, "pin order");
        assert_eq!(hex(&l.1), hex(&p.1), "pin {}", p.0);
    }
    assert_eq!(
        hex(&fold_semantics_pins(SIGN_SEMANTICS_PINS)),
        hex(&SIGN_SEMANTICS_ID)
    );
}

#[test]
fn the_verdict_scenario_separates_verify_from_verify_strict() {
    // the pinned verdicts are 1 1 / 0 0 / 0 0 / 1 0: the small-order R is the only case where
    // the two disagree, so a verify_strict that fell back to verify moves the pin
    let kp = KeyPair::from_seed(&[7u8; 32]);
    let sig = kp.sign(b"abc");
    assert!(kp.public().verify(b"abc", &sig) && kp.public().verify_strict(b"abc", &sig));
    let so = Signature(bytes64(SMALL_ORDER_R));
    assert!(kp.public().verify(b"alice-sign strict", &so));
    assert!(!kp.public().verify_strict(b"alice-sign strict", &so));
}

#[test]
fn the_key_check_scenario_reaches_every_verdict() {
    // each refusal is reached, in the order the check runs: the identity written as y = p + 1
    // is refused as non-canonical before its order is looked at
    let codes: Vec<u8> = KEY_CHECKS.iter().map(|k| key_code(k)).collect();
    assert_eq!(codes, [0, 3, 2, 2, 0, 1, 4]);
    assert_eq!(
        PublicKey::from_bytes(&bytes32(KEY_CHECKS[0])).map(|k| *k.as_bytes()),
        Ok(bytes32(KEY_CHECKS[0]))
    );
}

#[test]
fn the_documented_value_is_the_constant_and_no_previous_identifier_is_listed() {
    let doc = include_str!("../src/semantics.rs");
    // a whole line of the doc, whatever the checkout's line endings (a Windows checkout may be CRLF)
    let want = format!("//! {}", hex(&SIGN_SEMANTICS_ID));
    assert!(
        doc.lines().any(|l| l.trim_end() == want),
        "the hex form in the module doc"
    );
    assert!(PREVIOUS_SIGN_SEMANTICS_IDS.is_empty());
}

#[test]
fn the_fold_does_not_depend_on_the_order_the_table_is_written_in() {
    // the table is written sorted; the fold sorts it again, so any order folds to the same id
    let mut reversed: Vec<(&str, [u8; 32])> = SIGN_SEMANTICS_PINS.to_vec();
    reversed.reverse();
    assert_eq!(fold_semantics_pins(&reversed), SIGN_SEMANTICS_ID);
}
