cmake_minimum_required(VERSION 3.24)
project(logos_intents_module LANGUAGES CXX)

find_package(LogosSdk REQUIRED)
find_package(nlohmann_json REQUIRED)

set(LOGOS_GENERATED_DIR "${CMAKE_CURRENT_SOURCE_DIR}/generated" CACHE PATH
    "Directory containing generated intents_module bindings")
set(LOGOS_PLACEMENT "direct" CACHE STRING "Logos placement mode (direct or process)")
option(LOGOS_SHARED_RUNTIME "Link the shared C++ runtime (requires LOGOS_PLACEMENT=process)" OFF)

add_library(logos_intents_module SHARED
    "${LOGOS_GENERATED_DIR}/intents_module_module.cpp"
    src/intent_rules.cpp
    src/lcn_intents_engine.cpp
    src/lcn_intents_module.cpp
)

target_include_directories(logos_intents_module PRIVATE
    "${LOGOS_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(logos_intents_module PRIVATE nlohmann_json::nlohmann_json)

set_source_files_properties(
    src/lcn_intents_engine.cpp
    src/lcn_intents_module.cpp
    PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra;-Wpedantic;-Werror"
)

set(_cfg_args
    TARGET logos_intents_module
    EXPORTS_MAP "${LOGOS_GENERATED_DIR}/intents_module.map"
    EXPORTS_EXP "${LOGOS_GENERATED_DIR}/intents_module.exp"
    PLACEMENT "${LOGOS_PLACEMENT}"
)
if(LOGOS_SHARED_RUNTIME)
    list(APPEND _cfg_args SHARED_RUNTIME)
endif()

logos_configure_module_target(${_cfg_args})
