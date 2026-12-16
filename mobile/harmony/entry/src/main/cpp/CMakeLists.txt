cmake_minimum_required(VERSION 3.16)
project(persona_bridge LANGUAGES CXX)

if(NOT DEFINED PERSONA_MOBILE_LIBRARY)
    message(FATAL_ERROR "Set PERSONA_MOBILE_LIBRARY to the Rust libpersona_mobile.so for OHOS_ARCH")
endif()

add_library(persona_mobile SHARED IMPORTED)
set_target_properties(persona_mobile PROPERTIES
    IMPORTED_LOCATION "${PERSONA_MOBILE_LIBRARY}"
    IMPORTED_NO_SONAME TRUE)

add_library(persona_bridge SHARED napi_bridge.cpp biometric_huks.cpp)
set_target_properties(persona_bridge PROPERTIES BUILD_WITH_INSTALL_RPATH TRUE INSTALL_RPATH "$ORIGIN")
target_compile_features(persona_bridge PRIVATE cxx_std_17)
target_include_directories(persona_bridge PRIVATE ../../../../../ios/include)
target_link_libraries(persona_bridge PRIVATE persona_mobile libace_napi.z.so libhuks_ndk.z.so)
