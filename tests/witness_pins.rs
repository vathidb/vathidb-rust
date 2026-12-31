//! Witness key pins: a damaged pin is never replaced by whoever answers, and a witness that
//! can't be reached for its key is one failed answer for the quorum, not the end.

mod common;

use std::fs;

use common::tmp;
use common::witness_cli::{vathidb_in, witness};

#[test]
fn a_damaged_pin_is_refused_and_kept() {
    let state = tmp("pins-damaged").with_extension("state");
    let address = witness(&tmp("pins-damaged-w").with_extension("d"));
    let pins = state.join("witness-keys");
    fs::create_dir_all(&pins).unwrap();
    let pin = pins.join(address.replace(':', "_"));
    fs::write(&pin, [0xff, 0xfe, b'P']).unwrap();
    let db = tmp("pins-damaged-db");
    let o = vathidb_in(
        &state,
        &["put", db.to_str().unwrap(), "from Pooja"],
        &[("VATHIDB_WITNESS", &address)],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("witness key pin"));
    assert_eq!(fs::read(&pin).unwrap(), [0xff, 0xfe, b'P']);
}

#[test]
fn two_of_three_witnesses_are_enough_on_first_use() {
    let state = tmp("pins-quorum").with_extension("state");
    let _ = fs::remove_dir_all(&state);
    let a = witness(&tmp("pins-quorum-a").with_extension("d"));
    let b = witness(&tmp("pins-quorum-b").with_extension("d"));
    let list = format!("{a},{b},127.0.0.1:1");
    let db = tmp("pins-quorum-db");
    let env = [("VATHIDB_WITNESS", list.as_str())];
    let o = vathidb_in(
        &state,
        &["put", db.to_str().unwrap(), "from Pooja Gosika"],
        &env,
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}
