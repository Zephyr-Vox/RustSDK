use zephyrvox_wire::{EnvelopeError, ResponseMeta, decode_envelope};

#[test]
fn p0_envelope_preserves_extra_error_data_alongside_fields() {
    let raw = br#"{"code":"channel.full","message":"full","retryable":false,"data":{"fields":{"channel_id":"full"},"capacity":8}}"#;
    let err = decode_envelope::<serde_json::Value>(raw, None).unwrap_err();
    match err {
        EnvelopeError::Protocol(proto) => {
            assert_eq!(
                proto.fields.get("channel_id").map(String::as_str),
                Some("full")
            );
            assert_eq!(
                proto.details.get("capacity").and_then(|v| v.as_i64()),
                Some(8),
                "sibling keys alongside `fields` must be preserved in details, got: {:?}",
                proto.details
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn p0_headers_malformed_duplicate_does_not_clobber_valid_value() {
    let meta = ResponseMeta::from_headers([
        ("ETag", "\"channel:1:2\""),
        ("ETag", "   "),
        ("X-Zephyr-Command-ID", "42"),
        ("X-Zephyr-Command-ID", "not-a-number"),
        ("Retry-After", "10"),
        ("Retry-After", "bogus"),
    ]);
    assert_eq!(meta.etag.as_ref().map(|e| e.as_str()), Some("\"channel:1:2\""));
    assert_eq!(meta.command_id.map(|c| c.get()), Some(42));
    assert_eq!(meta.retry_after.map(|d| d.as_secs()), Some(10));
}
