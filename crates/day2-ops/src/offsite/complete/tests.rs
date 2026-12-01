use super::*;
use serde_json::{Value, json};

const PREFIX: &str = "app/run";
const HASH: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn expected() -> Vec<(String, u64)> {
    vec![
        ("app/run/backup.json".into(), 7),
        ("app/run/worker".into(), 3),
    ]
}

fn recorded_data() -> Value {
    // Independent fixed wire expectation, not a call to the encoder or its
    // inventory logic. These are synthetic DATA, not storage/native receipts.
    json!({"format":1,"backup_json_sha256":HASH,"bytes":10,"objects":[
        {"name":"app/run/backup.json","bytes":7},
        {"name":"app/run/worker","bytes":3}
    ]})
}

fn check(value: &Value, entries: &[(String, u64)]) -> Result<()> {
    verify_marker_data(&serde_json::to_vec(value)?, PREFIX, HASH, entries)
}

#[test]
fn actual_codec_matches_the_independent_existing_wire_and_full_inventory() -> Result<()> {
    let body = serde_json::to_vec(&recorded_data())?;
    verify_marker_data(&body, PREFIX, HASH, &expected())?;
    let encoded = prepare_marker_data(PREFIX, HASH, expected())?;
    assert_eq!(encoded, serde_json::to_vec_pretty(&recorded_data())?);
    assert_eq!(serde_json::from_slice::<Value>(&encoded)?, recorded_data());
    let mut reversed = recorded_data();
    reversed["objects"].as_array_mut().unwrap().reverse();
    check(&reversed, &expected())?;
    Ok(())
}

#[test]
fn set_size_prefix_digest_and_manifest_perturbations_refuse() -> Result<()> {
    for (pointer, replacement) in [
        ("/format", json!(2)),
        ("/bytes", json!(11)),
        (
            "/backup_json_sha256",
            json!(format!("sha256:{}", "b".repeat(64))),
        ),
        ("/objects/0/bytes", json!(8)),
        ("/objects/0/name", json!("app/run-extra/backup.json")),
        ("/objects/0/name", json!("app/run/other.json")),
        ("/objects/1/name", json!("app/run/COMPLETE")),
        ("/objects/1/name", json!("app/run/../worker")),
        ("/objects/1/name", json!("app/run/./worker")),
        ("/objects/1/name", json!("app/run/a//worker")),
        ("/objects/1/name", json!("app/run/worker/")),
        ("/objects/1/name", json!("app/run/foreign name")),
    ] {
        let mut changed = recorded_data();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        assert!(check(&changed, &expected()).is_err(), "{pointer}");
    }
    let mut missing = recorded_data();
    missing["objects"].as_array_mut().unwrap().pop();
    assert!(check(&missing, &expected()).is_err());
    let mut extra = recorded_data();
    extra["objects"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"app/run/extra","bytes":0}));
    assert!(check(&extra, &expected()).is_err());
    assert!(
        verify_marker_data(
            &serde_json::to_vec(&recorded_data())?,
            "app/ru",
            HASH,
            &expected()
        )
        .is_err()
    );
    for hash in [
        "",
        "sha256:ABCDEF",
        "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(prepare_marker_data(PREFIX, hash, expected()).is_err());
    }
    Ok(())
}

#[test]
fn duplicate_zero_sized_members_refuse_on_both_sides_before_map_collection() -> Result<()> {
    let entries = vec![
        ("app/run/backup.json".into(), 7),
        ("app/run/empty".into(), 0),
    ];
    let good = json!({"format":1,"backup_json_sha256":HASH,"bytes":7,"objects":[
        {"name":"app/run/backup.json","bytes":7},{"name":"app/run/empty","bytes":0}
    ]});
    check(&good, &entries)?;
    let mut duplicate = good.clone();
    duplicate["objects"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"app/run/empty","bytes":0}));
    // The map and sum would be identical if duplicates were silently collected.
    assert!(check(&duplicate, &entries).is_err());
    let mut expected_duplicate = entries.clone();
    expected_duplicate.push(("app/run/empty".into(), 0));
    assert!(check(&good, &expected_duplicate).is_err());
    assert!(prepare_marker_data(PREFIX, HASH, expected_duplicate).is_err());
    Ok(())
}

#[test]
fn all_structs_are_map_only_duplicate_key_safe_and_errors_are_closed() -> Result<()> {
    let base = serde_json::to_string(&recorded_data())?;
    let mut cases = vec![
        serde_json::to_string(&json!([HASH, 10, 1, recorded_data()["objects"]]))?,
        "null".into(),
        format!("{base} false"),
        base.replacen("\"format\":1", "\"format\":1,\"\\u0066ormat\":1", 1),
        base.replacen("\"bytes\":7", "\"bytes\":7,\"\\u0062ytes\":7", 1),
        base.replacen(
            "\"name\":",
            "\"name\":\"app/run/backup.json\",\"\\u006eame\":",
            1,
        ),
    ];
    for (pointer, value) in [
        ("/objects/0", json!([7, "app/run/backup.json"])),
        ("/objects/0", Value::Null),
        ("/objects", json!({})),
        ("/objects/0/bytes", json!("7")),
        ("/objects/0/bytes", json!(-1)),
        ("/objects/0/name", Value::Null),
        ("/format", json!(1.0)),
        ("/format", json!("1")),
        ("/backup_json_sha256", Value::Null),
    ] {
        let mut changed = recorded_data();
        *changed.pointer_mut(pointer).unwrap() = value;
        cases.push(serde_json::to_string(&changed)?);
    }
    let private = "SYNTHETIC_PRIVATE_MARKER_VALUE";
    for pointer in ["/unexpected", "/objects/0/unexpected", "/objects/0/name"] {
        let mut changed = recorded_data();
        if pointer == "/unexpected" {
            changed["unexpected"] = json!(private);
        } else if pointer == "/objects/0/unexpected" {
            changed["objects"][0]["unexpected"] = json!(private);
        } else {
            changed["objects"][0]["name"] = json!(private);
        }
        cases.push(serde_json::to_string(&changed)?);
    }
    for body in cases {
        assert_ne!(body, base);
        let error = verify_marker_data(body.as_bytes(), PREFIX, HASH, &expected()).unwrap_err();
        for shown in [format!("{error:#}"), format!("{error:?}")] {
            assert!(shown.starts_with("offsite_complete_"));
            assert!(!shown.contains(private));
            assert!(!shown.contains("unexpected"));
            assert!(!shown.contains(PREFIX));
        }
    }
    Ok(())
}

#[test]
fn full_existing_file_limit_and_independent_byte_node_path_bounds_are_pinned() -> Result<()> {
    assert_eq!(super::super::MAX_FILES, 32_768);
    assert_eq!(super::super::MAX_DEPTH, 16);
    assert_eq!(MAX_JSON_NODES, 98_309);
    let mut entries = vec![("app/run/backup.json".into(), 1)];
    for n in 1..super::super::MAX_FILES {
        entries.push((format!("app/run/f{n}"), 1));
    }
    let body = prepare_marker_data(PREFIX, HASH, entries.clone())?;
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["objects"]
            .as_array()
            .unwrap()
            .len(),
        32_768
    );
    verify_marker_data(&body, PREFIX, HASH, &entries)?;
    let mut extra = entries.clone();
    extra.push(("app/run/extra".into(), 0));
    assert!(prepare_marker_data(PREFIX, HASH, extra).is_err());
    let oversized = vec![b' '; MAX_MARKER_BYTES + 1];
    assert_eq!(
        verify_marker_data(&oversized, PREFIX, HASH, &entries)
            .unwrap_err()
            .to_string(),
        "offsite_complete_budget"
    );
    assert!(
        prepare_marker_data(PREFIX, HASH, vec![("app/run/backup.json".into(), u64::MAX)]).is_err()
    );
    let long = format!("app/run/{}", "a".repeat(MAX_OBJECT_NAME_BYTES));
    assert!(
        prepare_marker_data(
            PREFIX,
            HASH,
            vec![("app/run/backup.json".into(), 1), (long, 0)]
        )
        .is_err()
    );
    let deep = format!("app/run/{}file", "d/".repeat(17));
    assert!(
        prepare_marker_data(
            PREFIX,
            HASH,
            vec![("app/run/backup.json".into(), 1), (deep, 0)]
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn independent_inventory_mutation_histories_replay_twice() -> Result<()> {
    let mut first = None;
    for _ in 0..2 {
        let mut actual = Vec::new();
        let mut oracle = Vec::new();
        for seed in 0..16 {
            for step in 0..8 {
                let cut = (seed + 3 * step) % 8;
                let mut value = recorded_data();
                match cut {
                    0 => {}
                    1 => value["objects"].as_array_mut().unwrap().reverse(),
                    2 => value["bytes"] = json!(9),
                    3 => value["objects"][0]["name"] = json!("other/run/backup.json"),
                    4 => {
                        value["objects"].as_array_mut().unwrap().pop();
                    }
                    5 => value["objects"][1]["bytes"] = json!(4),
                    6 => value["format"] = json!(2),
                    _ => value["objects"][1] = json!([3, "app/run/worker"]),
                }
                actual.push(check(&value, &expected()).is_ok());
                oracle.push(matches!(cut, 0 | 1));
            }
        }
        assert_eq!(actual, oracle);
        if let Some(first) = &first {
            assert_eq!(&actual, first);
        } else {
            first = Some(actual);
        }
    }
    Ok(())
}
