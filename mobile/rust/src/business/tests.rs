use super::*;
use crate::state::{cstr, reset_state, temp_db_path, test_lock};
use std::ffi::CStr;

/// A ready unlocked service (temporary database + account creation).
fn init_unlocked(tag: &str) -> String {
    let db_path = temp_db_path(tag);
    let db = cstr(&db_path);
    let pw = cstr("master-pin");
    let result = unsafe { crate::persona_service_init(db.as_ptr(), pw.as_ptr()) };
    assert!(result.success, "init failed for {}", tag);
    unsafe { crate::persona_free_result(result) };
    db_path
}

fn take_json(ptr: *mut c_char) -> serde_json::Value {
    assert!(!ptr.is_null(), "envelope pointer must not be null");
    // SAFETY: the pointer comes from this library's into_raw and is freed immediately after reading
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    unsafe { crate::persona_free_string(ptr) };
    serde_json::from_str(&text).expect("envelope is valid JSON")
}

fn expect_ok(ptr: *mut c_char) -> serde_json::Value {
    let value = take_json(ptr);
    assert_eq!(value["ok"], json!(true), "expected ok envelope: {}", value);
    value
}

fn expect_err(ptr: *mut c_char) -> String {
    let value = take_json(ptr);
    assert_eq!(
        value["ok"],
        json!(false),
        "expected error envelope: {}",
        value
    );
    value["error"].as_str().unwrap().to_string()
}

fn call_list_identities() -> *mut c_char {
    persona_identity_list()
}

#[test]
fn business_entries_require_initialized_service() {
    let _guard = test_lock();
    reset_state();

    let id = cstr("00000000-0000-0000-0000-000000000001");
    // Valid payload (input parsing passes) → only then is the uninitialized service check reached
    let payload = cstr(r#"{"name":"x","identity_type":"Personal"}"#);
    assert_eq!(
        expect_err(call_list_identities()),
        "Service not initialized"
    );
    assert_eq!(
        expect_err(persona_identity_list_summary()),
        "Service not initialized"
    );
    assert_eq!(
        expect_err(unsafe { persona_identity_get(id.as_ptr()) }),
        "Service not initialized"
    );
    assert_eq!(
        expect_err(unsafe { persona_identity_create(payload.as_ptr()) }),
        "Service not initialized"
    );
    assert_eq!(
        expect_err(unsafe { persona_credential_search(cstr("x").as_ptr()) }),
        "Service not initialized"
    );
    // auto variant: omitting identity_id parses fine (Option), then the
    // uninitialized check fires the same way
    let auto_payload = cstr(
        r#"{"name":"x","credential_type":"Password","security_level":"High",
            "credential_data":{"Password":{"password":"p","email":null,"security_questions":[]}}}"#,
    );
    assert_eq!(
        expect_err(unsafe { persona_credential_create_auto(auto_payload.as_ptr()) }),
        "Service not initialized"
    );
    let mobile_create_payload = cstr(
        r#"{"identity_id":"00000000-0000-0000-0000-000000000001","name":"x","credential_type":"Password","security_level":"High","credential_data":{"Password":{"password":"p","email":null,"security_questions":[]}}}"#,
    );
    assert_eq!(
        expect_err(unsafe { persona_credential_create_mobile(mobile_create_payload.as_ptr()) }),
        "Service not initialized"
    );
    assert_eq!(
        expect_err(unsafe { persona_credential_list_summary(id.as_ptr()) }),
        "Service not initialized"
    );
    assert_eq!(
        expect_err(unsafe { persona_totp_code(id.as_ptr()) }),
        "Service not initialized"
    );

    // Bad UUID / bad JSON are rejected before the uninitialized check (input parsing runs first)
    let bad_uuid = cstr("not-a-uuid");
    assert_eq!(
        expect_err(unsafe { persona_identity_get(bad_uuid.as_ptr()) }),
        "Invalid UUID format"
    );
    let bad_json = cstr("{oops");
    let message = expect_err(unsafe { persona_identity_create(bad_json.as_ptr()) });
    assert!(
        message.starts_with("Invalid JSON payload"),
        "unexpected: {}",
        message
    );
    // Null-pointer defense: ptr_to_str's null branch
    assert_eq!(
        expect_err(unsafe { persona_identity_create(std::ptr::null()) }),
        "null argument"
    );
}

#[test]
fn identity_crud_round_trip() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-identity");

    // create: preset type + optional metadata
    let created = expect_ok(unsafe {
        persona_identity_create(
            cstr(
                r#"{"name":"Work Phone","identity_type":"Work","description":"day job",
                "email":"ops@persona.dev","phone":"+8613800000000"}"#,
            )
            .as_ptr(),
        )
    });
    let identity_id = created["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["data"]["identity_type"], json!("Work"));
    assert_eq!(created["data"]["email"], json!("ops@persona.dev"));

    // create: unmatched identity_type falls back to Custom
    let custom = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Alias","identity_type":"Stage"}"#).as_ptr())
    });
    assert_eq!(custom["data"]["identity_type"], json!({"Custom":"Stage"}));

    // list: the fresh database holds exactly these two
    let list = expect_ok(call_list_identities());
    assert_eq!(list["data"].as_array().unwrap().len(), 2);

    // get: a valid UUID hits; an invalid UUID reports a format error
    let got = expect_ok(unsafe { persona_identity_get(cstr(&identity_id).as_ptr()) });
    assert_eq!(got["data"]["name"], json!("Work Phone"));
    let bad_uuid = cstr("zzz");
    assert_eq!(
        expect_err(unsafe { persona_identity_get(bad_uuid.as_ptr()) }),
        "Invalid UUID format"
    );

    // update: submit the whole object from get with modified fields
    let mut updated = got["data"].clone();
    updated["name"] = json!("Work Phone Renamed");
    let updated_json = cstr(&updated.to_string());
    let update_result = expect_ok(unsafe { persona_identity_update(updated_json.as_ptr()) });
    assert_eq!(update_result["data"]["name"], json!("Work Phone Renamed"));
    let reread = expect_ok(unsafe { persona_identity_get(cstr(&identity_id).as_ptr()) });
    assert_eq!(reread["data"]["name"], json!("Work Phone Renamed"));

    // delete: real delete (true) + repeat delete (false)
    let deleted = expect_ok(unsafe { persona_identity_delete(cstr(&identity_id).as_ptr()) });
    assert_eq!(deleted["data"], json!(true));
    let deleted_again = expect_ok(unsafe { persona_identity_delete(cstr(&identity_id).as_ptr()) });
    assert_eq!(deleted_again["data"], json!(false));

    assert_ok_shutdown();
}

#[test]
fn credential_round_trip_with_decryption() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-credential");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Dev","identity_type":"Personal"}"#).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();

    // create: password credential (plaintext goes into the encrypted envelope, the key never leaves the Rust side)
    let payload = format!(
        r#"{{"identity_id":"{}","name":"GitHub","credential_type":"Password",
            "security_level":"High",
            "credential_data":{{"Password":{{"password":"hunter2",
            "email":"me@persona.dev","security_questions":[]}}}}}}"#,
        identity_id
    );
    let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
    let credential_id = created["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["data"]["name"], json!("GitHub"));

    // list: metadata is visible; the ciphertext field is present in the
    // listing (Credential serialization includes encrypted_data), but the
    // plaintext must never leak
    let list = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    let list_text = list.to_string();
    assert!(
        !list_text.contains("hunter2"),
        "ciphertext listing must not leak plaintext: {}",
        list_text
    );

    // data: decrypted read-back matches what was written (proof of the encryption round trip)
    let data = expect_ok(unsafe { persona_credential_data(cstr(&credential_id).as_ptr()) });
    assert_eq!(data["data"]["Password"]["password"], json!("hunter2"));
    assert_eq!(data["data"]["Password"]["email"], json!("me@persona.dev"));

    // search: hits by name metadata
    let hits = expect_ok(unsafe { persona_credential_search(cstr("Git").as_ptr()) });
    assert_eq!(hits["data"].as_array().unwrap().len(), 1);

    // TOTP on a non-TwoFactor credential → type error envelope
    assert_eq!(
        expect_err(unsafe { persona_totp_code(cstr(&credential_id).as_ptr()) }),
        "Credential is not a TwoFactor entry"
    );

    // read after delete → "Credential not found"
    let deleted = expect_ok(unsafe { persona_credential_delete(cstr(&credential_id).as_ptr()) });
    assert_eq!(deleted["data"], json!(true));
    assert_eq!(
        expect_err(unsafe { persona_credential_data(cstr(&credential_id).as_ptr()) }),
        "Credential not found"
    );

    assert_ok_shutdown();
}

fn create_password_credential(identity_id: &str, name: &str, password: &str) -> String {
    let payload = format!(
        r#"{{"identity_id":"{}","name":"{}","credential_type":"Password",
            "security_level":"High",
            "credential_data":{{"Password":{{"password":"{}",
            "email":"me@persona.dev","security_questions":[]}}}}}}"#,
        identity_id, name, password
    );
    let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
    created["data"]["id"].as_str().unwrap().to_string()
}

#[test]
fn credential_create_auto_provisions_a_default_identity_on_a_fresh_vault() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-credential-auto");

    // no identity_id in the payload, and the fresh vault has no identities:
    // the auto variant provisions the default persona, then creates the entry
    let payload = cstr(
        r#"{"name":"Auto Entry","credential_type":"Password","security_level":"High",
            "username":"test-user","url":"https://example.test",
            "credential_data":{"Password":{"password":"hunter2","email":null,"security_questions":[]}}}"#,
    );
    let created = expect_ok(unsafe { persona_credential_create_auto(payload.as_ptr()) });
    assert_eq!(created["data"]["name"], json!("Auto Entry"));

    // exactly one identity now exists, named 默认分身, and it owns the entry
    let identities = expect_ok(persona_identity_list());
    let list = identities["data"].as_array().unwrap();
    assert_eq!(list.len(), 1, "default identity provisioned once");
    assert_eq!(list[0]["name"], json!("默认分身"));
    let identity_id = list[0]["id"].as_str().unwrap().to_string();
    let owned = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
    assert_eq!(owned["data"].as_array().unwrap().len(), 1);
    assert_eq!(owned["data"][0]["username"], json!("test-user"));
    assert_eq!(owned["data"][0]["url"], json!("https://example.test"));

    // a second auto entry reuses the provisioned identity (no duplicate persona)
    let second = cstr(
        r#"{"name":"Auto Entry 2","credential_type":"Password","security_level":"Medium",
            "credential_data":{"Password":{"password":"p2","email":null,"security_questions":[]}}}"#,
    );
    expect_ok(unsafe { persona_credential_create_auto(second.as_ptr()) });
    let identities_again = expect_ok(persona_identity_list());
    assert_eq!(identities_again["data"].as_array().unwrap().len(), 1);

    // both entries are searchable by name metadata
    let hits = expect_ok(unsafe { persona_credential_search(cstr("Auto Entry").as_ptr()) });
    assert_eq!(hits["data"].as_array().unwrap().len(), 2);

    // an explicit identity_id is honored verbatim (strict behavior preserved)
    let other = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Work","identity_type":"Work"}"#).as_ptr())
    });
    let other_id = other["data"]["id"].as_str().unwrap().to_string();
    let pinned = format!(
        r#"{{"identity_id":"{}","name":"Pinned","credential_type":"Password",
            "security_level":"Low",
            "credential_data":{{"Password":{{"password":"p3","email":null,"security_questions":[]}}}}}}"#,
        other_id
    );
    let pinned_created =
        expect_ok(unsafe { persona_credential_create_auto(cstr(&pinned).as_ptr()) });
    let owned_list = expect_ok(unsafe { persona_credential_list(cstr(&other_id).as_ptr()) });
    assert_eq!(owned_list["data"].as_array().unwrap().len(), 1);
    assert_eq!(pinned_created["data"]["name"], json!("Pinned"));

    assert_ok_shutdown();
}

#[test]
fn credential_update_round_trip_and_error_envelopes() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-credential-update");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Dev","identity_type":"Personal"}"#).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
    let credential_id = create_password_credential(&identity_id, "GitHub", "hunter2");

    // Metadata update: only the provided fields change
    let update = format!(
        r#"{{"credential_id":"{}","name":"GitHub Renamed",
            "url":"  https://github.com  ","username":"octocat",
            "notes":"work account","tags":["dev","work"],"is_favorite":true,
            "security_level":"Medium"}}"#,
        credential_id
    );
    let updated = expect_ok(unsafe { persona_credential_update(cstr(&update).as_ptr()) });
    assert_eq!(updated["data"]["name"], json!("GitHub Renamed"));
    assert_eq!(updated["data"]["url"], json!("https://github.com"));
    assert_eq!(updated["data"]["username"], json!("octocat"));
    assert_eq!(updated["data"]["notes"], json!("work account"));
    assert_eq!(updated["data"]["tags"], json!(["dev", "work"]));
    assert_eq!(updated["data"]["is_favorite"], json!(true));
    assert_eq!(updated["data"]["security_level"], json!("Medium"));

    // Read-back via the list surface (metadata) survives the update
    let list = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
    let row = &list["data"].as_array().unwrap()[0];
    assert_eq!(row["id"], json!(credential_id));
    assert_eq!(row["name"], json!("GitHub Renamed"));
    assert_eq!(row["tags"], json!(["dev", "work"]));
    // The listing never leaks the plaintext payload
    assert!(!list.to_string().contains("hunter2"));

    // Secret update: re-seal the payload, metadata stays as-is
    let secret = format!(
        r#"{{"credential_id":"{}","credential_data":{{"Password":{{"password":"n3w-s3cr3t",
            "email":"me@persona.dev","security_questions":[]}}}}}}"#,
        credential_id
    );
    expect_ok(unsafe { persona_credential_update_data(cstr(&secret).as_ptr()) });
    let data = expect_ok(unsafe { persona_credential_data(cstr(&credential_id).as_ptr()) });
    assert_eq!(data["data"]["Password"]["password"], json!("n3w-s3cr3t"));
    let relisted = expect_ok(unsafe { persona_credential_list(cstr(&identity_id).as_ptr()) });
    assert_eq!(relisted["data"][0]["name"], json!("GitHub Renamed"));
    assert_eq!(relisted["data"][0]["is_favorite"], json!(true));

    // Empty string clears optional metadata (desktop's contract)
    let clear = format!(
        r#"{{"credential_id":"{}","url":"","notes":""}}"#,
        credential_id
    );
    let cleared = expect_ok(unsafe { persona_credential_update(cstr(&clear).as_ptr()) });
    assert_eq!(cleared["data"]["url"], serde_json::Value::Null);
    assert_eq!(cleared["data"]["notes"], serde_json::Value::Null);

    // Input errors return the unified error envelope
    assert!(
        expect_err(unsafe { persona_credential_update(cstr("not-a-uuid").as_ptr()) })
            .starts_with("Invalid JSON payload"),
        "a non-UUID credential_id is a payload error"
    );
    let missing_id = Uuid::new_v4();
    let missing = format!(r#"{{"credential_id":"{}","name":"Ghost"}}"#, missing_id);
    assert_eq!(
        expect_err(unsafe { persona_credential_update(cstr(&missing).as_ptr()) }),
        "Credential not found"
    );
    let missing_secret = format!(
        r#"{{"credential_id":"{}","credential_data":{{"Password":{{"password":"x",
            "email":"e","security_questions":[]}}}}}}"#,
        missing_id
    );
    assert!(
        expect_err(unsafe { persona_credential_update_data(cstr(&missing_secret).as_ptr()) })
            .contains("not found"),
        "missing secret target must report not found"
    );
    assert!(
        expect_err(unsafe { persona_credential_update(cstr("{oops").as_ptr()) })
            .starts_with("Invalid JSON payload")
    );
    assert_eq!(
        expect_err(unsafe { persona_credential_update(std::ptr::null()) }),
        "null argument"
    );

    assert_ok_shutdown();
}

#[test]
fn locked_service_rejects_credential_updates() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-credential-update-locked");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Dev","identity_type":"Personal"}"#).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
    let credential_id = create_password_credential(&identity_id, "Locked", "hunter2");

    assert!(crate::persona_service_lock().success);
    let update = format!(r#"{{"credential_id":"{}","name":"Nope"}}"#, credential_id);
    let message = expect_err(unsafe { persona_credential_update(cstr(&update).as_ptr()) });
    assert!(
        message.to_lowercase().contains("lock"),
        "unexpected error: {}",
        message
    );
    let locked_summary = expect_err(persona_identity_list_summary());
    assert!(locked_summary.to_lowercase().contains("lock"));
    let identity_id = cstr(&Uuid::new_v4().to_string());
    let locked_credentials =
        expect_err(unsafe { persona_credential_list_summary(identity_id.as_ptr()) });
    assert!(locked_credentials.to_lowercase().contains("lock"));
    let secret = format!(
        r#"{{"credential_id":"{}","credential_data":{{"Password":{{"password":"x",
            "email":"e","security_questions":[]}}}}}}"#,
        credential_id
    );
    let message = expect_err(unsafe { persona_credential_update_data(cstr(&secret).as_ptr()) });
    assert!(
        message.to_lowercase().contains("lock"),
        "unexpected error: {}",
        message
    );

    // No existence oracle: the lock gate fires before the row lookup,
    // so an unknown id is refused exactly like a real one
    let ghost = format!(r#"{{"credential_id":"{}","name":"Ghost"}}"#, Uuid::new_v4());
    let message = expect_err(unsafe { persona_credential_update(cstr(&ghost).as_ptr()) });
    assert!(
        message.to_lowercase().contains("lock"),
        "locked vault must not reveal existence: {}",
        message
    );

    // Works again after unlock is restored
    assert!(unsafe { crate::persona_service_unlock(cstr("master-pin").as_ptr()) }.success);
    expect_ok(unsafe { persona_credential_update(cstr(&update).as_ptr()) });

    assert_ok_shutdown();
}

#[test]
fn totp_code_returns_structured_payload() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-totp");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Ops","identity_type":"Work"}"#).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
    // High, not Critical: this FFI fixture has no root-secret unlock
    // edge (`V1-SEC-005`), so Critical would lock the data read below —
    // the structured-payload assertion stays off the root tier (its
    // coverage lives in the core service tests).
    let payload = format!(
        r#"{{"identity_id":"{}","name":"Admin 2FA","credential_type":"TwoFactor",
            "security_level":"High",
            "credential_data":{{"TwoFactor":{{"secret_key":"JBSWY3DPEHPK3PXP",
            "issuer":"Persona","account_name":"ops@persona.dev",
            "algorithm":"SHA1","digits":6,"period":30}}}}}}"#,
        identity_id
    );
    let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
    let credential_id = created["data"]["id"].as_str().unwrap().to_string();

    let code =
        expect_ok(unsafe { persona_totp_code(cstr(&credential_id).as_ptr()) })["data"].clone();
    let digits = code["digits"].as_u64().unwrap() as usize;
    assert_eq!(digits, 6);
    let generated = code["code"].as_str().unwrap();
    assert_eq!(generated.len(), digits);
    assert!(generated.bytes().all(|b| b.is_ascii_digit()));
    let remaining = code["remaining_seconds"].as_u64().unwrap();
    assert!(
        (1..=30).contains(&remaining),
        "remaining out of range: {}",
        remaining
    );
    assert_eq!(code["period"], json!(30));
    assert_eq!(code["issuer"], json!("Persona"));
    assert_eq!(code["account_name"], json!("ops@persona.dev"));

    let mut hotp: serde_json::Value = serde_json::from_str(&payload).unwrap();
    hotp["credential_data"]["TwoFactor"]["hotp"] = json!(true);
    hotp["credential_data"]["TwoFactor"]["initial_counter"] = json!(5);
    let created = expect_ok(unsafe { persona_credential_create(cstr(&hotp.to_string()).as_ptr()) });
    let id = created["data"]["id"].as_str().unwrap();
    let error = expect_err(unsafe { persona_totp_code(cstr(id).as_ptr()) });
    assert!(error.contains("explicit counter"), "{error}");

    assert_ok_shutdown();
}

#[test]
fn mobile_picker_summaries_omit_identity_contacts_and_credential_ciphertext() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-mobile-summary");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(
            r#"{"name":"Work","identity_type":"Work","email":"work@example.test","phone":"555-0100"}"#,
        ).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
    let payload = format!(
        r#"{{"identity_id":"{identity_id}","name":"Mail","credential_type":"Password","security_level":"High","credential_data":{{"Password":{{"password":"mobile-summary-secret","email":"work@example.test","security_questions":[]}}}}}}"#
    );
    let credential = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
    let credential_id = credential["data"]["id"].as_str().unwrap();

    let identities = expect_ok(persona_identity_list_summary());
    let identity_summary = &identities["data"][0];
    assert_eq!(identity_summary["id"], json!(identity_id));
    assert!(identity_summary.get("email").is_none());
    assert!(identity_summary.get("phone").is_none());
    assert!(identity_summary.get("ssh_key").is_none());

    let credentials =
        expect_ok(unsafe { persona_credential_list_summary(cstr(&identity_id).as_ptr()) });
    let credential_summary = &credentials["data"][0];
    assert_eq!(credential_summary["id"], json!(credential_id));
    assert!(credential_summary.get("encrypted_data").is_none());
    assert!(credential_summary.get("wrapped_item_key").is_none());
    assert!(credential_summary.get("notes").is_none());
    assert!(!credentials.to_string().contains("mobile-summary-secret"));

    assert_ok_shutdown();
}

#[test]
fn mobile_credential_create_returns_only_id_and_persists_safe_metadata() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-mobile-create");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Personal","identity_type":"Personal"}"#).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();
    let payload = format!(
        r#"{{"identity_id":"{identity_id}","name":"Example Login","credential_type":"Password","security_level":"High","username":"user@example.test","url":"https://example.test/login","credential_data":{{"Password":{{"password":"mobile-create-secret","email":"user@example.test","security_questions":[]}}}}}}"#
    );
    let created = expect_ok(unsafe { persona_credential_create_mobile(cstr(&payload).as_ptr()) });
    assert_eq!(created["data"].as_object().unwrap().len(), 1);
    let credential_id = created["data"]["id"].as_str().unwrap();
    assert!(!created.to_string().contains("mobile-create-secret"));

    let summaries =
        expect_ok(unsafe { persona_credential_list_summary(cstr(&identity_id).as_ptr()) });
    let summary = summaries["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == json!(credential_id))
        .expect("new credential is visible after listing");
    assert_eq!(summary["name"], json!("Example Login"));
    assert_eq!(summary["username"], json!("user@example.test"));
    assert_eq!(summary["url"], json!("https://example.test/login"));
    assert!(!summaries.to_string().contains("mobile-create-secret"));
    assert!(summary.get("encrypted_data").is_none());
    assert!(summary.get("wrapped_item_key").is_none());

    assert_ok_shutdown();
}

#[test]
fn totp_code_supports_game_token_provider() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-gametoken");

    let identity = expect_ok(unsafe {
        persona_identity_create(cstr(r#"{"name":"Player","identity_type":"Personal"}"#).as_ptr())
    });
    let identity_id = identity["data"]["id"].as_str().unwrap().to_string();

    // Steam Guard token: base64 shared_secret, provider=steam_guard
    let payload = format!(
        r#"{{"identity_id":"{}","name":"Steam Guard","credential_type":"TwoFactor",
            "security_level":"High",
            "credential_data":{{"GameToken":{{"provider":"steam_guard",
            "secret_key":"MDEyMzQ1Njc4OWFiY2RlZmdoaWo=",
            "issuer":"Steam","account_name":"player_one","url":null}}}}}}"#,
        identity_id
    );
    let created = expect_ok(unsafe { persona_credential_create(cstr(&payload).as_ptr()) });
    let credential_id = created["data"]["id"].as_str().unwrap().to_string();

    let code =
        expect_ok(unsafe { persona_totp_code(cstr(&credential_id).as_ptr()) })["data"].clone();
    let generated = code["code"].as_str().unwrap();
    assert_eq!(generated.len(), 5, "steam guard code is five chars");
    assert!(
        generated
            .bytes()
            .all(|b| b"23456789BCDFGHJKMNPQRTVWXY".contains(&b)),
        "code {generated} outside the Steam alphabet"
    );
    let remaining = code["remaining_seconds"].as_u64().unwrap();
    assert!((1..=30).contains(&remaining));
    assert_eq!(code["period"], json!(30));
    assert_eq!(code["digits"], json!(5));
    assert_eq!(code["algorithm"], json!("STEAM_GUARD"));
    assert_eq!(code["issuer"], json!("Steam"));
    assert_eq!(code["account_name"], json!("player_one"));

    // Unknown provider (bound type, e.g. a future Tencent security
    // center) → error rather than a fabricated code
    let bound_payload = format!(
        r#"{{"identity_id":"{}","name":"Bound token","credential_type":"TwoFactor",
            "security_level":"High",
            "credential_data":{{"GameToken":{{"provider":"tencent_security",
            "secret_key":"MDEyMzQ1Njc4OWFiY2RlZmdoaWo=",
            "issuer":"Tencent","account_name":"player_one","url":null}}}}}}"#,
        identity_id
    );
    let bound = expect_ok(unsafe { persona_credential_create(cstr(&bound_payload).as_ptr()) });
    let bound_id = bound["data"]["id"].as_str().unwrap().to_string();
    let err = expect_err(unsafe { persona_totp_code(cstr(&bound_id).as_ptr()) });
    assert!(
        err.contains("Unsupported game token provider"),
        "unexpected error: {}",
        err
    );

    assert_ok_shutdown();
}

#[test]
fn locked_service_rejects_business_calls() {
    let _guard = test_lock();
    reset_state();
    init_unlocked("biz-locked");

    assert!(crate::persona_service_lock().success);
    let message = expect_err(call_list_identities());
    assert!(
        message.to_lowercase().contains("lock"),
        "unexpected error: {}",
        message
    );

    // Works again after unlock is restored
    assert!(unsafe { crate::persona_service_unlock(cstr("master-pin").as_ptr()) }.success);
    expect_ok(call_list_identities());

    assert_ok_shutdown();
}

fn assert_ok_shutdown() {
    let result = crate::persona_shutdown();
    assert!(result.success);
    unsafe { crate::persona_free_result(result) };
}
