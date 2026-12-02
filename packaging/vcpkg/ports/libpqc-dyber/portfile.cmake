vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO dyber-pqc/libpqc-dyber
    REF "v${VERSION}"
    # Set at release time: vcpkg prints the expected value when this is wrong.
    SHA512 0
    HEAD_REF main
)

string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "dynamic" PQC_SHARED)
string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "static" PQC_STATIC)

vcpkg_check_features(OUT_FEATURE_OPTIONS FEATURE_OPTIONS
    FEATURES
        tools PQC_BUILD_CLI
)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        ${FEATURE_OPTIONS}
        -DPQC_BUILD_SHARED=${PQC_SHARED}
        -DPQC_BUILD_STATIC=${PQC_STATIC}
        -DPQC_CLI_LINK_SHARED=${PQC_SHARED}
        -DPQC_BUILD_TESTS=OFF
        -DPQC_BUILD_BENCHMARKS=OFF
)

vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME libpqc-dyber CONFIG_PATH lib/cmake/libpqc-dyber)
vcpkg_fixup_pkgconfig()

if("tools" IN_LIST FEATURES)
    vcpkg_copy_tools(TOOL_NAMES pqc-cli AUTO_CLEAN)
endif()

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")

file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE-APACHE" "${SOURCE_PATH}/LICENSE-MIT")
