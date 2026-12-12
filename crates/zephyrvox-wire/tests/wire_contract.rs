use std::time::Duration;

use zephyrvox_types::{ControlConnectionId, ErrorCode};
use zephyrvox_wire::{
    EnvelopeError, Fingerprint, ResponseMeta, ServerCard, ServerCardError, TransportScheme,
    WsCloseCode, decode_envelope,
};

#[test]
fn fingerprint_lenient_parsing_and_canonical_rendering() {
    let canonical = "fa02eade27dcf53d2d4becccbdeea0f2f995c2ac6c816595106a0917e4f5402c";
    let fp = Fingerprint::parse_canonical(canonical).unwrap();

    let pasted = "SHA256:FA:02:EA:DE:27:DC:F5:3D-2D:4B:EC:CC:BD:EE:A0:F2 F9:95:C2:AC:6C:81:65:95:10:6A:09:17:E4:F5:40:2C";
    assert_eq!(Fingerprint::parse(pasted).unwrap(), fp);
    assert_eq!(fp.to_string(), canonical);
    assert!(Fingerprint::parse_canonical(&canonical.to_uppercase()).is_err());
}

#[test]
fn server_card_builder_serde_and_urls() {
    let fp1 = Fingerprint::parse_canonical(
        "fa02eade27dcf53d2d4becccbdeea0f2f995c2ac6c816595106a0917e4f5402c",
    )
    .unwrap();
    let fp2 = Fingerprint::parse_canonical(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();

    // Arbitrary query order + unknown future query params + uppercase fp
    let raw = format!(
        "zephyrvoxs://[::1]:8745?invite=abc123&future=ignored&fp={}&v=1",
        fp1.to_hex().to_uppercase()
    );
    let card: ServerCard = raw.parse().unwrap();
    assert_eq!(card.scheme(), TransportScheme::Tls);
    assert_eq!(card.host(), "::1");
    assert_eq!(card.port(), 8745);
    assert_eq!(card.fingerprint(), Some(fp1));
    assert_eq!(card.invite(), Some("abc123"));

    let rotated = card.with_fingerprint(fp2).without_invite();
    assert_eq!(rotated.fingerprint(), Some(fp2));
    assert_eq!(rotated.invite(), None);
    let json = serde_json::to_string(&rotated).unwrap();
    assert_eq!(serde_json::from_str::<ServerCard>(&json).unwrap(), rotated);

    let cid = ControlConnectionId::parse_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_eq!(
        rotated.ws_url("/api/v1/ws", Some(cid)).unwrap().as_str(),
        "wss://[::1]:8745/api/v1/ws?replaces=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    // TLS without fp is rejected per Protocol v1.
    assert_eq!(
        ServerCard::parse("zephyrvoxs://example.com:8745?v=1").unwrap_err(),
        ServerCardError::MissingFingerprint
    );
}

#[test]
fn envelope_and_headers_decode_protocol_v1() {
    let ok_json = br#"{"code":"ok","message":"","data":{"hello":"world"}}"#;
    let decoded: serde_json::Value = decode_envelope(ok_json, None).unwrap();
    assert_eq!(decoded["hello"], "world");

    let err_json = br#"{"code":"request.invalid_parameters","message":"invalid","retryable":false,"data":{"fields":{"username":"too short"}}}"#;
    let err = decode_envelope::<serde_json::Value>(err_json, Some(Duration::from_secs(5)))
        .unwrap_err();
    match err {
        EnvelopeError::Protocol(proto) => {
            assert_eq!(proto.code, ErrorCode::RequestInvalidParameters);
            assert_eq!(proto.fields.get("username").map(String::as_str), Some("too short"));
            assert_eq!(proto.retry_after, Some(Duration::from_secs(5)));
            assert!(!proto.retryable);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let meta = ResponseMeta::from_headers([
        ("ETag", "\"channel:1:2\""),
        ("X-Zephyr-Command-ID", "42"),
        ("X-Zephyr-State-GEID", "99"),
        ("X-Zephyr-Sync-Required", "true"),
        ("Retry-After", "12"),
    ]);
    assert_eq!(meta.etag.unwrap().as_str(), "\"channel:1:2\"");
    assert_eq!(meta.command_id.unwrap().get(), 42);
    assert_eq!(meta.state_geid.unwrap().get(), 99);
    assert!(meta.sync_required);
    assert_eq!(meta.retry_after, Some(Duration::from_secs(12)));

    assert!(WsCloseCode::TokenExpired.requires_token_refresh());
    assert!(WsCloseCode::ServerShuttingDown.is_reconnectable());
    assert!(!WsCloseCode::AuthRevoked.is_reconnectable());
    assert!(!WsCloseCode::Replaced.is_reconnectable());
}
