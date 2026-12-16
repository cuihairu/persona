#include "biometric_huks.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string_view>
#include <sys/random.h>
#include <vector>

#include <huks/native_huks_api.h>
#include <huks/native_huks_param.h>
#include <huks/native_huks_type.h>

namespace persona::biometric {
namespace {
constexpr char KEY_ALIAS_TEXT[] = "persona.vault.master-key.v1";
constexpr size_t NONCE_LENGTH = 12;
constexpr size_t GCM_TAG_LENGTH = 16;
constexpr size_t MASTER_KEY_LENGTH = 32;

enum class Operation { Encrypt, Decrypt };

struct ActiveSession {
    Operation operation;
    std::array<uint8_t, TOKEN_SIZE> handle{};
    uint32_t handleSize = TOKEN_SIZE;
    std::array<uint8_t, TOKEN_CHALLENGE_LEN> challenge{};
    uint32_t challengeSize = TOKEN_CHALLENGE_LEN;
    std::array<uint8_t, NONCE_LENGTH> nonce{};
    std::vector<uint8_t> input;
};

std::mutex sessionMutex;
std::unique_ptr<ActiveSession> activeSession;

void Wipe(std::vector<uint8_t> &value)
{
    volatile uint8_t *bytes = value.empty() ? nullptr : value.data();
    for (size_t i = 0; i < value.size(); ++i) bytes[i] = 0;
    value.clear();
}

template<size_t N>
void Wipe(std::array<uint8_t, N> &value)
{
    volatile uint8_t *bytes = value.data();
    for (size_t i = 0; i < value.size(); ++i) bytes[i] = 0;
}

void SetError(std::string &error, const char *operation, OH_Huks_Result result)
{
    error = operation;
    error += " failed (HUKS ";
    error += std::to_string(result.errorCode);
    error += ")";
}

OH_Huks_Blob KeyAlias()
{
    return {static_cast<uint32_t>(sizeof(KEY_ALIAS_TEXT) - 1),
            reinterpret_cast<uint8_t *>(const_cast<char *>(KEY_ALIAS_TEXT))};
}

bool BuildParams(const std::vector<OH_Huks_Param> &params,
                 OH_Huks_ParamSet **paramSet,
                 std::string &error)
{
    OH_Huks_Result result = OH_Huks_InitParamSet(paramSet);
    if (result.errorCode != OH_HUKS_SUCCESS) {
        SetError(error, "Initialize HUKS parameters", result);
        return false;
    }
    result = OH_Huks_AddParams(*paramSet, params.data(), static_cast<uint32_t>(params.size()));
    if (result.errorCode == OH_HUKS_SUCCESS) result = OH_Huks_BuildParamSet(paramSet);
    if (result.errorCode == OH_HUKS_SUCCESS) return true;
    SetError(error, "Build HUKS parameters", result);
    OH_Huks_FreeParamSet(paramSet);
    return false;
}

OH_Huks_Param UIntParam(uint32_t tag, uint32_t value)
{
    OH_Huks_Param param{};
    param.tag = tag;
    param.uint32Param = value;
    return param;
}

OH_Huks_Param BoolParam(uint32_t tag, bool value)
{
    OH_Huks_Param param{};
    param.tag = tag;
    param.boolParam = value;
    return param;
}

OH_Huks_Param BlobParam(uint32_t tag, const uint8_t *data, uint32_t size)
{
    OH_Huks_Param param{};
    param.tag = tag;
    param.blob = {size, const_cast<uint8_t *>(data)};
    return param;
}

bool EnsureKey(std::string &error)
{
    OH_Huks_Blob alias = KeyAlias();
    OH_Huks_Result exists = OH_Huks_IsKeyItemExist(&alias, nullptr);
    if (exists.errorCode == OH_HUKS_SUCCESS) return true;
    if (exists.errorCode != OH_HUKS_ERR_CODE_ITEM_NOT_EXIST) {
        SetError(error, "Check HUKS key", exists);
        return false;
    }

    std::vector<OH_Huks_Param> params{
        UIntParam(OH_HUKS_TAG_ALGORITHM, OH_HUKS_ALG_AES),
        UIntParam(OH_HUKS_TAG_PURPOSE, OH_HUKS_KEY_PURPOSE_ENCRYPT | OH_HUKS_KEY_PURPOSE_DECRYPT),
        UIntParam(OH_HUKS_TAG_KEY_SIZE, OH_HUKS_AES_KEY_SIZE_256),
        UIntParam(OH_HUKS_TAG_BLOCK_MODE, OH_HUKS_MODE_GCM),
        UIntParam(OH_HUKS_TAG_PADDING, OH_HUKS_PADDING_NONE),
        BoolParam(OH_HUKS_TAG_NO_AUTH_REQUIRED, false),
        UIntParam(OH_HUKS_TAG_USER_AUTH_TYPE,
                  OH_HUKS_USER_AUTH_TYPE_FACE | OH_HUKS_USER_AUTH_TYPE_FINGERPRINT),
        UIntParam(OH_HUKS_TAG_AUTH_TIMEOUT, 0),
        UIntParam(OH_HUKS_TAG_KEY_AUTH_ACCESS_TYPE,
                  OH_HUKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL),
        UIntParam(OH_HUKS_TAG_KEY_AUTH_PURPOSE,
                  OH_HUKS_KEY_PURPOSE_ENCRYPT | OH_HUKS_KEY_PURPOSE_DECRYPT),
        UIntParam(OH_HUKS_TAG_CHALLENGE_TYPE, OH_HUKS_CHALLENGE_TYPE_NORMAL),
        UIntParam(OH_HUKS_TAG_USER_AUTH_MODE, OH_HUKS_USER_AUTH_MODE_LOCAL),
        UIntParam(OH_HUKS_TAG_AUTH_STORAGE_LEVEL, OH_HUKS_AUTH_STORAGE_LEVEL_DE),
    };
    OH_Huks_ParamSet *paramsSet = nullptr;
    if (!BuildParams(params, &paramsSet, error)) return false;
    OH_Huks_Result generated = OH_Huks_GenerateKeyItem(&alias, paramsSet, nullptr);
    OH_Huks_FreeParamSet(&paramsSet);
    if (generated.errorCode == OH_HUKS_SUCCESS) return true;
    SetError(error, "Create biometric HUKS key", generated);
    return false;
}

bool DecodeHex(const std::string &hex, std::vector<uint8_t> &bytes)
{
    if (hex.empty() || hex.size() % 2 != 0 || hex.size() > 4096) return false;
    auto nibble = [](char value) -> int {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    };
    bytes.resize(hex.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        const int high = nibble(hex[i * 2]);
        const int low = nibble(hex[i * 2 + 1]);
        if (high < 0 || low < 0) {
            Wipe(bytes);
            return false;
        }
        bytes[i] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

std::string EncodeHex(const uint8_t *bytes, size_t size)
{
    constexpr char DIGITS[] = "0123456789abcdef";
    std::string output(size * 2, '0');
    for (size_t i = 0; i < size; ++i) {
        output[i * 2] = DIGITS[bytes[i] >> 4];
        output[i * 2 + 1] = DIGITS[bytes[i] & 0x0f];
    }
    return output;
}

void AbortActive()
{
    if (!activeSession) return;
    OH_Huks_Blob handle{activeSession->handleSize, activeSession->handle.data()};
    OH_Huks_AbortSession(&handle, nullptr);
    Wipe(activeSession->handle);
    Wipe(activeSession->challenge);
    Wipe(activeSession->nonce);
    Wipe(activeSession->input);
    activeSession.reset();
}

bool Begin(Operation operation,
           const uint8_t *nonce,
           const uint8_t *input,
           size_t inputSize,
           std::string &challengeHex,
           std::string &error)
{
    AbortActive();
    if (!EnsureKey(error)) return false;
    auto session = std::make_unique<ActiveSession>();
    session->operation = operation;
    if (nonce != nullptr) std::copy_n(nonce, NONCE_LENGTH, session->nonce.begin());
    if (input != nullptr && inputSize > 0) session->input.assign(input, input + inputSize);

    const uint32_t purpose = operation == Operation::Encrypt
        ? OH_HUKS_KEY_PURPOSE_ENCRYPT : OH_HUKS_KEY_PURPOSE_DECRYPT;
    std::vector<OH_Huks_Param> params{
        UIntParam(OH_HUKS_TAG_ALGORITHM, OH_HUKS_ALG_AES),
        UIntParam(OH_HUKS_TAG_PURPOSE, purpose),
        UIntParam(OH_HUKS_TAG_BLOCK_MODE, OH_HUKS_MODE_GCM),
        UIntParam(OH_HUKS_TAG_PADDING, OH_HUKS_PADDING_NONE),
    };
    if (operation == Operation::Encrypt) {
        params.push_back(BlobParam(OH_HUKS_TAG_NONCE, session->nonce.data(), NONCE_LENGTH));
    } else {
        params.push_back(BlobParam(OH_HUKS_TAG_NONCE, session->nonce.data(), NONCE_LENGTH));
    }
    OH_Huks_ParamSet *paramSet = nullptr;
    if (!BuildParams(params, &paramSet, error)) return false;

    OH_Huks_Blob alias = KeyAlias();
    OH_Huks_Blob handle{TOKEN_SIZE, session->handle.data()};
    OH_Huks_Blob challenge{TOKEN_CHALLENGE_LEN, session->challenge.data()};
    OH_Huks_Result result = OH_Huks_InitSession(&alias, paramSet, &handle, &challenge);
    OH_Huks_FreeParamSet(&paramSet);
    if (result.errorCode != OH_HUKS_SUCCESS || challenge.size == 0 || challenge.size > session->challenge.size()) {
        if (result.errorCode == OH_HUKS_ERR_CODE_KEY_AUTH_PERMANENTLY_INVALIDATED) {
            OH_Huks_DeleteKeyItem(&alias, nullptr);
            error = "Biometric enrollment changed; unlock with the master password and enable biometrics again";
        } else if (result.errorCode == OH_HUKS_SUCCESS) {
            error = "HUKS returned an invalid biometric challenge";
        } else {
            SetError(error, "Start HUKS biometric session", result);
        }
        OH_Huks_Blob abortHandle{handle.size, session->handle.data()};
        OH_Huks_AbortSession(&abortHandle, nullptr);
        return false;
    }
    session->handleSize = handle.size;
    session->challengeSize = challenge.size;
    challengeHex = EncodeHex(session->challenge.data(), session->challengeSize);
    activeSession = std::move(session);
    return true;
}

bool Finish(const std::string &tokenHex,
            std::vector<uint8_t> &output,
            std::string &error)
{
    std::vector<uint8_t> token;
    if (!DecodeHex(tokenHex, token) || token.size() < 8 || token.size() > 1024) {
        error = "Invalid UserAuth token";
        return false;
    }
    if (!activeSession) {
        Wipe(token);
        error = "No HUKS biometric session is active";
        return false;
    }

    std::vector<OH_Huks_Param> params{
        UIntParam(OH_HUKS_TAG_ALGORITHM, OH_HUKS_ALG_AES),
        UIntParam(OH_HUKS_TAG_PURPOSE, activeSession->operation == Operation::Encrypt
            ? OH_HUKS_KEY_PURPOSE_ENCRYPT : OH_HUKS_KEY_PURPOSE_DECRYPT),
        UIntParam(OH_HUKS_TAG_BLOCK_MODE, OH_HUKS_MODE_GCM),
        UIntParam(OH_HUKS_TAG_PADDING, OH_HUKS_PADDING_NONE),
        BlobParam(OH_HUKS_TAG_AUTH_TOKEN, token.data(), static_cast<uint32_t>(token.size())),
    };
    OH_Huks_ParamSet *paramSet = nullptr;
    if (!BuildParams(params, &paramSet, error)) {
        Wipe(token);
        AbortActive();
        return false;
    }

    OH_Huks_Blob handle{activeSession->handleSize, activeSession->handle.data()};
    OH_Huks_Blob inData{static_cast<uint32_t>(activeSession->input.size()), activeSession->input.data()};
    output.resize(MASTER_KEY_LENGTH + GCM_TAG_LENGTH);
    OH_Huks_Blob outData{static_cast<uint32_t>(output.size()), output.data()};
    OH_Huks_Result result = OH_Huks_FinishSession(&handle, paramSet, &inData, &outData);
    OH_Huks_FreeParamSet(&paramSet);
    Wipe(token);
    if (result.errorCode != OH_HUKS_SUCCESS) {
        SetError(error, "Finish HUKS biometric session", result);
        Wipe(output);
        AbortActive();
        return false;
    }
    output.resize(outData.size);
    Wipe(activeSession->handle);
    Wipe(activeSession->challenge);
    Wipe(activeSession->nonce);
    Wipe(activeSession->input);
    activeSession.reset();
    return true;
}

} // namespace

bool BeginEnrollment(const std::array<uint8_t, 32> &masterKey,
                     std::string &challengeHex,
                     std::string &nonceHex,
                     std::string &error)
{
    std::lock_guard<std::mutex> lock(sessionMutex);
    std::array<uint8_t, NONCE_LENGTH> nonce{};
    size_t offset = 0;
    while (offset < nonce.size()) {
        ssize_t count = getrandom(nonce.data() + offset, nonce.size() - offset, 0);
        if (count <= 0) {
            Wipe(nonce);
            error = "Could not generate HUKS AES-GCM nonce";
            return false;
        }
        offset += static_cast<size_t>(count);
    }
    nonceHex = EncodeHex(nonce.data(), nonce.size());
    const bool success = Begin(Operation::Encrypt, nonce.data(), masterKey.data(),
                               masterKey.size(), challengeHex, error);
    Wipe(nonce);
    return success;
}

bool FinishEnrollment(const std::string &authTokenHex,
                      std::string &ciphertextHex,
                      std::string &error)
{
    std::lock_guard<std::mutex> lock(sessionMutex);
    std::vector<uint8_t> ciphertext;
    if (!Finish(authTokenHex, ciphertext, error)) return false;
    if (ciphertext.size() != MASTER_KEY_LENGTH + GCM_TAG_LENGTH) {
        Wipe(ciphertext);
        error = "HUKS returned an invalid encrypted master key";
        return false;
    }
    ciphertextHex = EncodeHex(ciphertext.data(), ciphertext.size());
    Wipe(ciphertext);
    return true;
}

bool BeginUnlock(const std::string &nonceHex,
                 const std::string &ciphertextHex,
                 std::string &challengeHex,
                 std::string &error)
{
    std::lock_guard<std::mutex> lock(sessionMutex);
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> ciphertext;
    if (!DecodeHex(nonceHex, nonce) || nonce.size() != NONCE_LENGTH ||
        !DecodeHex(ciphertextHex, ciphertext) ||
        ciphertext.size() != MASTER_KEY_LENGTH + GCM_TAG_LENGTH) {
        Wipe(nonce);
        Wipe(ciphertext);
        error = "Stored biometric wrapper is invalid";
        return false;
    }
    const bool success = Begin(Operation::Decrypt, nonce.data(), ciphertext.data(),
                               ciphertext.size(), challengeHex, error);
    Wipe(nonce);
    Wipe(ciphertext);
    return success;
}

bool FinishUnlock(const std::string &authTokenHex,
                 std::array<uint8_t, 32> &masterKey,
                 std::string &error)
{
    std::lock_guard<std::mutex> lock(sessionMutex);
    std::vector<uint8_t> plaintext;
    if (!Finish(authTokenHex, plaintext, error)) return false;
    if (plaintext.size() != masterKey.size()) {
        Wipe(plaintext);
        error = "HUKS returned an invalid master key";
        return false;
    }
    std::copy(plaintext.begin(), plaintext.end(), masterKey.begin());
    Wipe(plaintext);
    return true;
}

void Abort()
{
    std::lock_guard<std::mutex> lock(sessionMutex);
    AbortActive();
}

bool DeleteKey(std::string &error)
{
    std::lock_guard<std::mutex> lock(sessionMutex);
    AbortActive();
    OH_Huks_Blob alias = KeyAlias();
    OH_Huks_Result result = OH_Huks_DeleteKeyItem(&alias, nullptr);
    if (result.errorCode == OH_HUKS_SUCCESS || result.errorCode == OH_HUKS_ERR_CODE_ITEM_NOT_EXIST) {
        return true;
    }
    SetError(error, "Delete biometric HUKS key", result);
    return false;
}

} // namespace persona::biometric
