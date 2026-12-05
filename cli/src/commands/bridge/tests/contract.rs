use super::*;

#[derive(Deserialize)]
struct Case {
    name: String,
    request: serde_json::Value,
    response: serde_json::Value,
}

#[test]
fn bridge_envelopes_match_the_extension_contract_fixtures() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../../../browser/chromium-extension/test-fixtures/native-bridge.json"
    ))
    .unwrap();

    for case in cases {
        let request: BridgeRequest = serde_json::from_value(case.request.clone()).unwrap();
        assert_eq!(
            request.kind,
            case.request["type"].as_str().unwrap(),
            "{}",
            case.name
        );
        assert_eq!(
            request.request_id.as_deref(),
            case.request["request_id"].as_str()
        );
        assert_eq!(request.payload, case.request["payload"]);
        assert!(request.auth.is_none());

        let kind = case.response["type"].as_str().unwrap();
        let response = if case.response["ok"].as_bool().unwrap() {
            ok(request.request_id, kind, case.response["payload"].clone())
        } else {
            err(
                request.request_id,
                kind,
                format!("unknown_type: {}", request.kind),
            )
        };
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            case.response,
            "{}",
            case.name
        );
    }
}
