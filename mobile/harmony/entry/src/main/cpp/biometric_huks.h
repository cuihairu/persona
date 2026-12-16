#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace persona::biometric {

bool BeginEnrollment(const std::array<uint8_t, 32> &masterKey,
                     std::string &challengeHex,
                     std::string &nonceHex,
                     std::string &error);
bool FinishEnrollment(const std::string &authTokenHex,
                      std::string &ciphertextHex,
                      std::string &error);
bool BeginUnlock(const std::string &nonceHex,
                 const std::string &ciphertextHex,
                 std::string &challengeHex,
                 std::string &error);
bool FinishUnlock(const std::string &authTokenHex,
                 std::array<uint8_t, 32> &masterKey,
                 std::string &error);
void Abort();
bool DeleteKey(std::string &error);

} // namespace persona::biometric
