/*
 * persona-mobile C ABI 声明（与 mobile/rust/src/lib.rs 的 #[no_mangle]
 * 导出一一对应）。Swift 经 PersonaFFI modulemap 引入；链接静态库
 * libpersona_mobile.a（cargo build --target aarch64-apple-ios 产物）。
 */
#ifndef PERSONA_H
#define PERSONA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int32_t persona_init(void);

/* 返回本库分配的 C 字符串，用 persona_free_string 归还 */
const char *persona_version(void);

void persona_free_string(char *s);

typedef struct {
    bool success;
    char *error_message; /* 失败时非空，persona_free_result 归还 */
} PersonaResult;

void persona_free_result(PersonaResult result);

/* 打开 vault → 迁移 → 首次建户或认证；成功即解锁态 */
PersonaResult persona_service_init(const char *db_path, const char *master_password);

/* Open an existing vault in locked state for a hardware authentication flow. */
PersonaResult persona_service_init_locked(const char *db_path);

/* Verify the password and copy the 32-byte master key into a native buffer. */
PersonaResult persona_service_derive_master_key_for_biometric(const char *master_password,
                                                              uint8_t *output_key);

/* Unlock an initialized service using a master key returned by hardware. */
PersonaResult persona_service_unlock_with_master_key(const uint8_t *master_key,
                                                     size_t master_key_len);

PersonaResult persona_service_unlock(const char *master_password);

PersonaResult persona_service_lock(void);

bool persona_service_is_unlocked(void);

PersonaResult persona_shutdown(void);

/* ---- Remote auth FFI (PERSONA-MOBILE-002): business envelope
 * {"ok":bool,"error"?,"data"?} — a different key name from the lifecycle
 * layer's "success", parse accordingly.
 * Each call returns a heap JSON string owned by the caller (release with
 * persona_free_string; may be NULL when serialization fails). Remote calls
 * block on an internal tokio runtime — never invoke them on the UI thread.
 * They never touch the local vault service. */

/* Bootstrap SRP registration (needs the server's bootstrap Bearer); the
 * password chosen here is the login password. data: {"device": ...}. */
const char *persona_remote_register_device(const char *base_url, const char *bearer,
                                           const char *device_name, const char *password);

/* SRP login: reports this device's fingerprint to the server ledger
 * (PERSONA-DEVALERT-001). data: {"device","token" (15-min TTL),
 * "expires_in_secs","session_key_fingerprint"} — the raw session key never
 * crosses the bridge. */
const char *persona_remote_login(const char *base_url, const char *device_name,
                                 const char *password);

/* Login-awareness device registry (server JSON passed through verbatim
 * inside data). */
const char *persona_remote_devices(const char *base_url, const char *token);

/* ---- Business FFI (business.rs): identity/credential operations over the
 * unlocked vault; same business envelope as the remote layer. These calls run
 * SQLite + crypto on the native side and block — keep them off the UI thread.
 * Payloads/ids are null-terminated UTF-8; returned strings are released with
 * persona_free_string. List/search return data as a JSON array, the rest as
 * an object. */

/* Configures the sync emitter consumed by the next persona_service_init. */
PersonaResult persona_configure_sync(const char *server_url, const char *token);

/* payload JSON: {"name","identity_type" (preset enum name or custom),
 * "description"?,"email"?,"phone"?}. */
const char *persona_identity_create(const char *payload);

const char *persona_identity_list(void);

/* Mobile picker projection: id, name and identity_type only. */
const char *persona_identity_list_summary(void);

/* data is null when the id is absent. */
const char *persona_identity_get(const char *id);

/* payload is a full Identity JSON (including id; fetch-then-modify). */
const char *persona_identity_update(const char *payload);

const char *persona_identity_delete(const char *id);

/* payload JSON: {"identity_id","name","credential_type","security_level",
 * "credential_data":{...}} — credential_data is the externally tagged
 * CredentialData enum ({"Password":{...}} / {"TwoFactor":{...}} / …). */
const char *persona_credential_create(const char *payload);

/* Mobile create variant returns only the new credential ID. */
const char *persona_credential_create_mobile(const char *payload);

/* Metadata-only list for one identity (no decrypted payload). */
const char *persona_credential_list(const char *identity_id);

/* Mobile list projection: id, identity_id, name, credential_type, url,
 * username and is_favorite only. Ciphertext and record internals are omitted. */
const char *persona_credential_list_summary(const char *identity_id);

/* Decrypts and returns the credential payload (externally tagged JSON). */
const char *persona_credential_data(const char *credential_id);

/* data is a boolean indicating whether the row existed. */
const char *persona_credential_delete(const char *credential_id);

/* payload JSON: {"credential_id","name"?,"url"?,"username"?,"notes"?,
 * "tags"?,"is_favorite"?,"security_level"?} — metadata patch; only the
 * provided fields change ("" clears url/username/notes). The encrypted
 * payload is untouched (secret edits go through persona_credential_update_data). */
const char *persona_credential_update(const char *payload);

/* payload JSON: {"credential_id","credential_data":{...}} — replaces the
 * encrypted payload (externally tagged CredentialData, same shape as
 * persona_credential_create); re-sealed under the entry's existing item key. */
const char *persona_credential_update_data(const char *payload);

/* Full-text search over metadata; "" returns every credential. */
const char *persona_credential_search(const char *query);

/* Generate password(s): payload JSON {"length"?, "include_lowercase"?,
 * "include_uppercase"?, "include_numbers"?, "include_symbols"?,
 * "pronounceable"?, "words"?, "count"?} (all fields optional, core
 * defaults); data is {"passwords":[...]}. Pure computation — no unlock
 * needed; invalid options return the error envelope. */
const char *persona_generate_password(const char *payload);

/* Current TOTP code for a TwoFactor credential: data is
 * {"code","remaining_seconds","period","digits","algorithm","issuer",
 * "account_name"} — the secret never leaves the Rust side. */
const char *persona_totp_code(const char *credential_id);

#ifdef __cplusplus
}
#endif

#endif /* PERSONA_H */
