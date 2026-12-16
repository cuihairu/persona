#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include <napi/native_api.h>

#include "Persona.h"

namespace {
enum class Operation { Open, Unlock, Lock, Status };

struct Request {
    Operation operation;
    std::string path;
    std::string password;
    std::string error;
    bool success = false;
    bool unlocked = false;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    explicit Request(Operation operation) : operation(operation) {}
    ~Request()
    {
        volatile char *bytes = password.empty() ? nullptr : password.data();
        for (size_t i = 0; i < password.size(); ++i) {
            bytes[i] = 0;
        }
    }
};

enum class BusinessOperation {
    IdentityList,
    CredentialList,
    TotpCode,
    CredentialCreate,
    CredentialUpdate,
    GeneratePassword
};

void Wipe(std::string &value)
{
    volatile char *bytes = value.empty() ? nullptr : value.data();
    for (size_t i = 0; i < value.size(); ++i) bytes[i] = 0;
    value.clear();
}

struct BusinessRequest {
    BusinessOperation operation;
    std::string id;
    std::string payload;
    std::string result;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    explicit BusinessRequest(BusinessOperation operation) : operation(operation) {}
    ~BusinessRequest()
    {
        Wipe(payload);
        Wipe(result);
    }
};

bool ReadString(napi_env env, napi_value value, std::string &output)
{
    size_t length = 0;
    if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok ||
        length > 16 * 1024) {
        return false;
    }
    output.resize(length + 1);
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, value, output.data(), output.size(), &copied) != napi_ok) {
        return false;
    }
    output.resize(copied);
    return output.find('\0') == std::string::npos;
}

void Execute(napi_env, void *data)
{
    auto &request = *static_cast<Request *>(data);
    if (request.operation == Operation::Status) {
        request.success = true;
        request.unlocked = persona_service_is_unlocked();
        return;
    }

    PersonaResult result;
    switch (request.operation) {
        case Operation::Open:
            result = persona_service_init(request.path.c_str(), request.password.c_str());
            break;
        case Operation::Unlock:
            result = persona_service_unlock(request.password.c_str());
            break;
        case Operation::Lock:
            result = persona_service_lock();
            break;
        case Operation::Status:
            return;
    }
    request.success = result.success;
    request.unlocked = persona_service_is_unlocked();
    if (result.error_message != nullptr) {
        request.error = result.error_message;
    }
    persona_free_result(result);
}

void Complete(napi_env env, napi_status status, void *data)
{
    std::unique_ptr<Request> request(static_cast<Request *>(data));
    napi_value value = nullptr;
    if (status != napi_ok) {
        napi_create_string_utf8(env, "Native operation canceled", NAPI_AUTO_LENGTH, &value);
        napi_reject_deferred(env, request->deferred, value);
    } else {
        napi_create_object(env, &value);
        napi_value success;
        napi_value unlocked;
        napi_value error;
        napi_get_boolean(env, request->success, &success);
        napi_get_boolean(env, request->unlocked, &unlocked);
        if (request->error.empty()) {
            napi_get_null(env, &error);
        } else {
            napi_create_string_utf8(env, request->error.data(), request->error.size(), &error);
        }
        napi_set_named_property(env, value, "success", success);
        napi_set_named_property(env, value, "unlocked", unlocked);
        napi_set_named_property(env, value, "error", error);
        napi_resolve_deferred(env, request->deferred, value);
    }
    napi_delete_async_work(env, request->work);
}

template<Operation operation>
napi_value Queue(napi_env env, napi_callback_info info)
{
    auto request = std::make_unique<Request>(operation);
    std::array<napi_value, 2> args{};
    size_t count = args.size();
    if (napi_get_cb_info(env, info, &count, args.data(), nullptr, nullptr) != napi_ok) {
        return nullptr;
    }
    bool valid = true;
    if constexpr (operation == Operation::Open) {
        valid = count == 2 && ReadString(env, args[0], request->path) &&
            ReadString(env, args[1], request->password);
    } else if constexpr (operation == Operation::Unlock) {
        valid = count == 1 && ReadString(env, args[0], request->password);
    }
    if (!valid) {
        napi_throw_type_error(env, nullptr, "Invalid vault arguments");
        return nullptr;
    }

    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &request->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "Persona vault", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, Execute, Complete, request.get(), &request->work) != napi_ok) {
        napi_throw_error(env, nullptr, "Could not prepare the native vault operation");
        return nullptr;
    }
    if (napi_queue_async_work(env, request->work) != napi_ok) {
        napi_delete_async_work(env, request->work);
        napi_throw_error(env, nullptr, "Could not queue the native vault operation");
        return nullptr;
    }
    request.release();
    return promise;
}

napi_value Version(napi_env env, napi_callback_info)
{
    const char *version = persona_version();
    if (version == nullptr) {
        napi_throw_error(env, nullptr, "Could not read the native bridge version");
        return nullptr;
    }
    napi_value value = nullptr;
    napi_create_string_utf8(env, version, NAPI_AUTO_LENGTH, &value);
    persona_free_string(const_cast<char *>(version));
    return value;
}

void ExecuteBusiness(napi_env, void *data)
{
    auto &request = *static_cast<BusinessRequest *>(data);
    const char *json = nullptr;
    switch (request.operation) {
        case BusinessOperation::IdentityList:
            json = persona_identity_list_summary();
            break;
        case BusinessOperation::CredentialList:
            json = persona_credential_list_summary(request.id.c_str());
            break;
        case BusinessOperation::TotpCode:
            json = persona_totp_code(request.id.c_str());
            break;
        case BusinessOperation::CredentialCreate:
            json = persona_credential_create_mobile(request.payload.c_str());
            break;
        case BusinessOperation::CredentialUpdate:
            json = persona_credential_update(request.payload.c_str());
            break;
        case BusinessOperation::GeneratePassword:
            json = persona_generate_password(request.payload.c_str());
            break;
    }
    if (json == nullptr) {
        request.result = R"({"ok":false,"error":"Native bridge returned null"})";
        return;
    }
    Wipe(request.payload);
    request.result = json;
    persona_free_string(const_cast<char *>(json));
}

void CompleteBusiness(napi_env env, napi_status status, void *data)
{
    std::unique_ptr<BusinessRequest> request(static_cast<BusinessRequest *>(data));
    napi_value value = nullptr;
    if (status != napi_ok) {
        const char *error = R"({"ok":false,"error":"Native operation canceled"})";
        napi_create_string_utf8(env, error, NAPI_AUTO_LENGTH, &value);
    } else {
        napi_create_string_utf8(env, request->result.data(), request->result.size(), &value);
    }
    Wipe(request->result);
    napi_resolve_deferred(env, request->deferred, value);
    napi_delete_async_work(env, request->work);
}

template<BusinessOperation operation>
napi_value QueueBusiness(napi_env env, napi_callback_info info)
{
    auto request = std::make_unique<BusinessRequest>(operation);
    std::array<napi_value, 1> args{};
    size_t count = args.size();
    if (napi_get_cb_info(env, info, &count, args.data(), nullptr, nullptr) != napi_ok) {
        return nullptr;
    }
    constexpr size_t expected = operation == BusinessOperation::IdentityList ? 0 : 1;
    bool valid = count == expected;
    if constexpr (expected == 1) {
        if constexpr (operation == BusinessOperation::CredentialCreate ||
                      operation == BusinessOperation::CredentialUpdate ||
                      operation == BusinessOperation::GeneratePassword) {
            valid = valid && ReadString(env, args[0], request->payload) && !request->payload.empty();
        } else {
            valid = valid && ReadString(env, args[0], request->id) && !request->id.empty();
        }
    }
    if (!valid) {
        napi_throw_type_error(env, nullptr, "Invalid mobile business request");
        return nullptr;
    }

    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &request->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "Persona business", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, ExecuteBusiness, CompleteBusiness,
                               request.get(), &request->work) != napi_ok) {
        napi_throw_error(env, nullptr, "Could not prepare the native business operation");
        return nullptr;
    }
    if (napi_queue_async_work(env, request->work) != napi_ok) {
        napi_delete_async_work(env, request->work);
        napi_throw_error(env, nullptr, "Could not queue the native business operation");
        return nullptr;
    }
    request.release();
    return promise;
}

napi_value Init(napi_env env, napi_value exports)
{
    const napi_property_descriptor methods[] = {
        {"version", nullptr, Version, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"openVault", nullptr, Queue<Operation::Open>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"unlockVault", nullptr, Queue<Operation::Unlock>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"lockVault", nullptr, Queue<Operation::Lock>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vaultStatus", nullptr, Queue<Operation::Status>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"listIdentities", nullptr, QueueBusiness<BusinessOperation::IdentityList>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"listCredentials", nullptr, QueueBusiness<BusinessOperation::CredentialList>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"totpCode", nullptr, QueueBusiness<BusinessOperation::TotpCode>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"createCredential", nullptr, QueueBusiness<BusinessOperation::CredentialCreate>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"updateCredential", nullptr, QueueBusiness<BusinessOperation::CredentialUpdate>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"generatePassword", nullptr, QueueBusiness<BusinessOperation::GeneratePassword>, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods);
    return exports;
}

napi_module module = {1, 0, nullptr, Init, "persona_bridge", nullptr, {nullptr}};
}

extern "C" __attribute__((constructor)) void RegisterPersonaBridge()
{
    napi_module_register(&module);
}
