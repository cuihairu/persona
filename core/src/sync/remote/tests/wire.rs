use super::*;

#[test]
fn wire_round_trip_preserves_put() {
    let op = sample_put();
    let back = wire_to_op(op_to_wire(&op)).unwrap();
    assert_eq!(back, op);
}

#[test]
fn wire_round_trip_preserves_delete_tombstone() {
    let op = sample_delete();
    let back = wire_to_op(op_to_wire(&op)).unwrap();
    assert_eq!(back, op);
    assert!(back.is_tombstone());
}

#[test]
fn unknown_kind_survives_wire_as_unknown() {
    let mut op = sample_put();
    op.kind = ItemKind::Unknown;
    let back = wire_to_op(op_to_wire(&op)).unwrap();
    assert_eq!(back.kind, ItemKind::Unknown);

    // The main forward-compatibility case: a new kind string from a future client -> Unknown, never skipped
    assert_eq!(kind_from_wire("totp_seed_v9"), ItemKind::Unknown);
}

#[test]
fn corrupt_entries_are_skipped_not_fatal() {
    // A bad UUID
    let mut wire = op_to_wire(&sample_put());
    wire.op_id = "not-a-uuid".to_string();
    assert!(op_from_wire(to_in(wire)).is_none());

    // A payload with bad base64
    let mut wire = op_to_wire(&sample_put());
    wire.payload.as_mut().unwrap().ciphertext = "!!!".to_string();
    assert!(op_from_wire(to_in(wire)).is_none());

    // A put without a payload / a delete with one: a shape contradiction
    let mut wire = op_to_wire(&sample_put());
    wire.payload = None;
    assert!(op_from_wire(to_in(wire)).is_none());
    let mut wire = op_to_wire(&sample_delete());
    wire.payload = Some(persona_shared::sync::WirePayload {
        ciphertext: "AAAA".to_string(),
        wrapped_item_key: "AAAA".to_string(),
    });
    assert!(op_from_wire(to_in(wire)).is_none());

    // An unknown op type string
    let mut wire = op_to_wire(&sample_put());
    wire.op = "merge".to_string();
    assert!(op_from_wire(to_in(wire)).is_none());
}

#[test]
fn bad_timestamp_degrades_to_none_not_skip() {
    let mut wire = op_to_wire(&sample_put());
    wire.timestamp = Some("yesterday-ish".to_string());
    let back = op_from_wire(to_in(wire)).unwrap();
    assert_eq!(back.timestamp, None);
}

#[test]
fn kind_to_wire_covers_identity_and_passkey() {
    for kind in [ItemKind::Identity, ItemKind::Passkey] {
        let mut op = sample_put();
        op.kind = kind;
        let back = wire_to_op(op_to_wire(&op)).unwrap();
        assert_eq!(back.kind, kind);
    }
}

#[test]
fn soft_delete_marker_round_trips_on_put() {
    let mut op = sample_put();
    op.deleted_at = Some(
        chrono::DateTime::parse_from_rfc3339("2026-12-24T08:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc),
    );
    assert!(op.is_soft_delete());
    let wire = op_to_wire(&op);
    assert_eq!(
        wire.deleted_at.as_deref(),
        Some("2026-12-24T08:00:00+00:00"),
        "the marker must ride the wire as RFC 3339 text"
    );
    assert_eq!(wire.collection_id, None, "no collection binding locally");
    let back = wire_to_op(wire).unwrap();
    assert_eq!(back, op);
    assert!(back.is_soft_delete());
}

#[test]
fn delete_tombstone_marker_is_ignored_from_the_wire() {
    // A hard tombstone never carries the marker; even if a malformed remote
    // row arrives with one, the client strips it rather than preserving a
    // contradictory shape.
    let mut wire = op_to_wire(&sample_delete());
    wire.deleted_at = Some("2026-12-24T08:00:00Z".to_string());
    let back = op_from_wire(to_in(wire)).unwrap();
    assert!(back.is_tombstone());
    assert_eq!(back.deleted_at, None);
}

#[test]
fn missing_marker_degrades_to_active() {
    // Backward compatibility: an op relayed by a client predating soft
    // delete has no marker, and it reads as active — never hidden.
    let mut wire = op_to_wire(&sample_put());
    wire.deleted_at = Some("not-a-date".to_string());
    let back = op_from_wire(to_in(wire)).unwrap();
    assert_eq!(back.deleted_at, None, "bad marker degrades to active");
    assert!(!back.is_soft_delete());
}
