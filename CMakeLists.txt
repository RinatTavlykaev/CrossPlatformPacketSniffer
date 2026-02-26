cmake_minimum_required(VERSION 3.10)

project(CrossPlatformPacketSniffer VERSION 1.0.0)
configure_file(
    "${CMAKE_SOURCE_DIR}/include/version.h.in"
    "${CMAKE_BINARY_DIR}/generated/version.h"
)

set(BUILD_SHARED_LIBS OFF CACHE BOOL "Build shared libraries" FORCE)

message(WARNING [[Windows: Npcap (library and SDK) must be installed manually (https://npcap.com). Npcap is not distributed with this project.
Linux/Unix: libpcap must be installed manually (e.g., package libpcap-dev).
macOS: libpcap must be installed manually (e.g., brew install libpcap).
iOS: libpcap will be built automatically via "scripts/build_pcap_ios.cmake/".
Android: libpcap will be built automatically via "scripts/build_pcap_android.cmake/".]])

# Check CMake version for full presets support
if (CMAKE_VERSION VERSION_LESS "3.21")
    message(WARNING "You are running CMake version ${CMAKE_VERSION}. "
        "CMake 3.21 or newer is recommended for full CMakePresets.json support. "
        "The project will still build, but some presets may be unavailable.")
endif()

project(CrossPlatformPacketSniffer LANGUAGES C CXX)

include(GNUInstallDirs)

# Require at least C++17 for this project
set(CMAKE_CXX_STANDARD 17)

# Make the requirement strict: if the compiler does not support C++17, fail
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Disable compiler-specific extensions (e.g., gnu++17) to enforce pure ISO C++17
set(CMAKE_CXX_EXTENSIONS OFF)

# Optional: check if the compiler actually supports <filesystem>
include(CheckCXXSourceCompiles)

check_cxx_source_compiles("
    #include <filesystem>
    int main() {
        std::filesystem::path p = \"test.txt\";
        return 0;
    }" HAS_FILESYSTEM)

# If <filesystem> is not available, stop the build
if (NOT HAS_FILESYSTEM)
    message(FATAL_ERROR "Your compiler does not support <filesystem>. 
    Please upgrade your compiler or use a newer version of Visual Studio/GCC/Clang.")
endif()

# Option placeholder (can be used to emit tips or compile-time checks)
option(PCAP_REQUIRE_ROOT "Require root/admin for capture where needed" ON)
option(BUILD_SHARED_LIBS "Build shared libraries instead of static" OFF)

# Make sure custom find modules are visible
list(APPEND CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake")

# Robust iOS detection: rely on SDK name rather than system name
set(IOS FALSE)
if(APPLE)
    if(DEFINED CMAKE_OSX_SYSROOT)
        string(TOLOWER "${CMAKE_OSX_SYSROOT}" _osx_sysroot_lower)
        if(_osx_sysroot_lower MATCHES "iphoneos" OR _osx_sysroot_lower MATCHES "iphonesimulator")
            set(IOS TRUE)
        endif()
    endif()
endif()

# Include platform-specific libpcap builders (targets are added here)
# Note: add_dependencies must be called AFTER add_executable, so we include scripts now,
# but declare dependencies later.
if(ANDROID)
    include("${CMAKE_SOURCE_DIR}/scripts/build_pcap_android.cmake")
elseif(IOS)
    include("${CMAKE_SOURCE_DIR}/scripts/build_pcap_ios.cmake")
endif()

# Automatically collect all source and header files
file(GLOB_RECURSE PROJECT_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/src/*.cpp"
)
file(GLOB_RECURSE PROJECT_HEADERS CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/include/*.h"
    "${CMAKE_SOURCE_DIR}/include/*.hpp"
    "${CMAKE_SOURCE_DIR}/include/*.tpp"
)

# Remove header files from PROJECT_HEADERS to avoid duplicates
list(REMOVE_ITEM PROJECT_HEADERS
    "${CMAKE_SOURCE_DIR}/include/ViewController.h"
)
# Remove entry point files from PROJECT_SOURCES to avoid duplicates
list(REMOVE_ITEM PROJECT_SOURCES
    "${CMAKE_SOURCE_DIR}/src/main.cpp"
    "${CMAKE_SOURCE_DIR}/src/main.mm"
    "${CMAKE_SOURCE_DIR}/src/ios_bridge.mm"
    "${CMAKE_SOURCE_DIR}/src/ViewController.mm"
    "${CMAKE_SOURCE_DIR}/src/jni_bridge.cpp"
)

# Determine the entry point depending on the platform
if(WIN32 OR (UNIX AND NOT APPLE AND NOT ANDROID))
    # Windows and Linux -> main.cpp
    set(ENTRY_POINT src/main.cpp)
elseif(APPLE)
    if(IOS)
        # iOS -> main.mm + ios_bridge.mm
        set(ENTRY_POINT src/main.mm src/ios_bridge.mm)
        # Adding iOS UI files
        list(APPEND PROJECT_SOURCES
            "${CMAKE_SOURCE_DIR}/src/ViewController.mm"
        )
        # Adding a controller header (for IDE and installation)
        list(APPEND PROJECT_HEADERS
            "${CMAKE_SOURCE_DIR}/include/ViewController.h"
        )
    else()
        # macOS -> main.cpp
        set(ENTRY_POINT src/main.cpp)
    endif()
elseif(ANDROID)
    # Android -> jni_bridge.cpp
    set(ENTRY_POINT src/jni_bridge.cpp)
endif()

if(ANDROID)
    # JNI needs a shared library
    add_library(PacketSniffer SHARED
        ${ENTRY_POINT}
        ${PROJECT_SOURCES}
        ${PROJECT_HEADERS}
    )
else()
    # Executable with explicit entry point
    add_executable(PacketSniffer
        ${ENTRY_POINT}              # Explicitly specify the entry point
        ${PROJECT_SOURCES}          # Other source files
        ${PROJECT_HEADERS}          # Headers for the IDE
    )
endif()

# Ensure PacketSniffer waits for ExternalProject libpcap build on mobile targets
if(ANDROID)
    add_dependencies(PacketSniffer libpcap_android)
elseif(IOS)
    add_dependencies(PacketSniffer libpcap_ios)
endif()

# Find PCAP (uses FindPCAP.cmake)
find_package(PCAP REQUIRED)

# generated/version.h
target_include_directories(PacketSniffer PRIVATE "${CMAKE_BINARY_DIR}/generated")

# =========================
# Third-party libraries
# =========================

# Zlib
add_subdirectory("${CMAKE_SOURCE_DIR}/third_party_libraries/zlib")
target_link_libraries(PacketSniffer PRIVATE zlibstatic)
target_include_directories(PacketSniffer PRIVATE
    "${CMAKE_SOURCE_DIR}/third_party_libraries/zlib"
)

# Brotli
add_subdirectory("${CMAKE_SOURCE_DIR}/third_party_libraries/brotli")
target_link_libraries(PacketSniffer PRIVATE
    brotlicommon-static
    brotlidec-static
    brotlienc-static
)
target_include_directories(PacketSniffer PRIVATE
    "${CMAKE_SOURCE_DIR}/third_party_libraries/brotli/c/include"
)

# Include dirs and link libraries for PacketSniffer
target_include_directories(PacketSniffer PRIVATE
    ${PCAP_INCLUDE_DIRS}
    "${CMAKE_SOURCE_DIR}/include"
)
target_link_libraries(PacketSniffer PRIVATE ${PCAP_LIBRARIES})

# Root/admin warning for platforms that require elevated privileges
if(PCAP_REQUIRE_ROOT)
    if(WIN32)
        message(WARNING "Npcap/WinPcap may require administrator privileges. Ensure Npcap is installed in 'WinPcap-compatible mode'.")
    elseif(APPLE OR UNIX)
        message(WARNING "Packet capture may require root privileges. Run with 'sudo' or configure capabilities (e.g., setcap on Linux).")
    endif()
endif()

# Platform-specific settings
if(WIN32)
    # WinPcap/Npcap already handle ws2_32, no need to do it manually
endif()

if(APPLE)
    if(IOS)
        set_target_properties(PacketSniffer PROPERTIES
            MACOSX_BUNDLE TRUE
            MACOSX_BUNDLE_INFO_PLIST ${CMAKE_SOURCE_DIR}/cmake/Info.plist.in
        )
        target_link_libraries(PacketSniffer PRIVATE
            "-framework Foundation"
            "-framework UIKit"
        )
    else()
        set_target_properties(PacketSniffer PROPERTIES MACOSX_BUNDLE TRUE)
        target_link_libraries(PacketSniffer PRIVATE "-framework Foundation")
    endif()
endif()

if(ANDROID)
    target_link_libraries(PacketSniffer PRIVATE ${PCAP_LIBRARIES} log android)
    find_package(JNI REQUIRED)
    target_include_directories(PacketSniffer PRIVATE ${JNI_INCLUDE_DIRS})
endif()

if(UNIX AND NOT APPLE AND NOT ANDROID)
    find_package(Threads REQUIRED)
    target_link_libraries(PacketSniffer PRIVATE Threads::Threads)
endif()

# Platform messages
if(WIN32)
    message(STATUS "Building for Windows with Npcap/WinPcap")
elseif(IOS)
    message(STATUS "Building for iOS with libpcap (traffic access restricted by iOS)")
elseif(APPLE)
    message(STATUS "Building for macOS with libpcap")
elseif(ANDROID)
    message(STATUS "Building for Android with libpcap (NDK)")
else()
    message(STATUS "Building for Linux with libpcap")
endif()

# =========================
# Install rules
# =========================

# Install executable and libraries
if(ANDROID)
    install(TARGETS PacketSniffer
        LIBRARY DESTINATION libs/${ANDROID_ABI}
    )
else()
    install(TARGETS PacketSniffer
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}    # Executables (.exe, .out)
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}    # Shared libraries (.so, .dylib)
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}    # Static libraries (.lib, .a)
    )
endif()

# Install public headers
install(DIRECTORY ${CMAKE_SOURCE_DIR}/include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp" PATTERN "*.tpp"
    PATTERN "ViewController.h" EXCLUDE
)
# Adding ViewController.h for iOS only
if(APPLE)
    if(IOS)
        install(FILES ${CMAKE_SOURCE_DIR}/include/ViewController.h
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        )
    endif()
endif()

# Install configuration and license files (platform-specific placement)
if(EXISTS "${CMAKE_SOURCE_DIR}/config")
    if(WIN32)
        # On Windows, place config next to the executable
        install(DIRECTORY ${CMAKE_SOURCE_DIR}/config/
            DESTINATION ${CMAKE_INSTALL_BINDIR}/config
            FILES_MATCHING PATTERN "*.ini" PATTERN "*.conf" PATTERN "*.cfg"
        )
        # On Windows, place the pcaps demo files next to the executable
        install(DIRECTORY ${CMAKE_SOURCE_DIR}/demo_pcaps/
            DESTINATION ${CMAKE_INSTALL_BINDIR}/demo_pcaps
            FILES_MATCHING PATTERN "*.cap" PATTERN "*.pcap" PATTERN "*.pcapng"
        )
        install(DIRECTORY ${CMAKE_SOURCE_DIR}/LICENSES/
            DESTINATION ${CMAKE_INSTALL_BINDIR}/licenses
            FILES_MATCHING PATTERN "*.LICENSE"
        )
        install(FILES ${CMAKE_SOURCE_DIR}/THIRD_PARTY_NOTICES.md
            DESTINATION ${CMAKE_INSTALL_BINDIR}/licenses
        )
        message(STATUS "Windows build: config files and demo pcaps files will be installed next to the executable. "
                       "Npcap/WinPcap may require administrator privileges (WinPcap-compatible mode).")
        install(CODE "message(STATUS \"[Install] Windows: config files installed to ${CMAKE_INSTALL_BINDIR}/config.\")")
        install(CODE "message(STATUS \"[Install] Windows: demo pcaps files installed to ${CMAKE_INSTALL_BINDIR}/demo_pcaps.\")")
        install(CODE "message(STATUS \"[Install] Windows: license files installed to ${CMAKE_INSTALL_BINDIR}/licenses.\")")
        install(CODE "message(STATUS \"[Install] Windows: THIRD_PARTY_NOTICES.md installed to ${CMAKE_INSTALL_BINDIR}/licenses.\")")
    elseif(APPLE)
        if(IOS)
            # On iOS, resources are bundled inside the .app package
            install(DIRECTORY ${CMAKE_SOURCE_DIR}/config/
                DESTINATION Resources/config
                FILES_MATCHING PATTERN "*.ini" PATTERN "*.conf" PATTERN "*.cfg"
            )
            install(DIRECTORY ${CMAKE_SOURCE_DIR}/demo_pcaps/
                DESTINATION Resources/demo_pcaps
                FILES_MATCHING PATTERN "*.cap" PATTERN "*.pcap" PATTERN "*.pcapng"
            )
            install(DIRECTORY ${CMAKE_SOURCE_DIR}/LICENSES/
                DESTINATION Resources/licenses
                FILES_MATCHING PATTERN "*.LICENSE"
            )
            install(FILES ${CMAKE_SOURCE_DIR}/THIRD_PARTY_NOTICES.md
                DESTINATION Resources/licenses
            )
            message(STATUS "iOS build: config files are bundled into Resources/config; demo pcaps files are bundled into Resources/demo_pcaps. "
                           "Note: iOS restricts access to raw network traffic.")
            install(CODE "message(STATUS \"[Install] iOS: config files installed to Resources/config.\")")
            install(CODE "message(STATUS \"[Install] iOS: demo pcaps files installed to Resources/demo_pcaps.\")")
            install(CODE "message(STATUS \"[Install] iOS: license files installed to Resources/licenses.\")")
            install(CODE "message(STATUS \"[Install] iOS: THIRD_PARTY_NOTICES.md installed to Resources/licenses.\")")
        else()
            # On macOS, follow Unix-like convention
            install(DIRECTORY ${CMAKE_SOURCE_DIR}/config/
                DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/PacketSniffer
                FILES_MATCHING PATTERN "*.ini" PATTERN "*.conf" PATTERN "*.cfg"
            )
            install(DIRECTORY ${CMAKE_SOURCE_DIR}/demo_pcaps/
                DESTINATION ${CMAKE_INSTALL_DATADIR}/PacketSniffer/demo_pcaps
                FILES_MATCHING PATTERN "*.cap" PATTERN "*.pcap" PATTERN "*.pcapng"
            )
            install(DIRECTORY ${CMAKE_SOURCE_DIR}/LICENSES/
                DESTINATION ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses
                FILES_MATCHING PATTERN "*.LICENSE"
            )
            install(FILES ${CMAKE_SOURCE_DIR}/THIRD_PARTY_NOTICES.md
                DESTINATION ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses
            )
            message(STATUS "macOS build: config files will be installed under ${CMAKE_INSTALL_SYSCONFDIR}/PacketSniffer/.")
            message(STATUS "macOS build: demo pcaps files will be installed under ${CMAKE_INSTALL_DATADIR}/PacketSniffer/demo_pcaps/.")
            install(CODE "message(STATUS \"[Install] macOS: config files installed to ${CMAKE_INSTALL_SYSCONFDIR}/PacketSniffer/.\")")
            install(CODE "message(STATUS \"[Install] macOS: demo pcaps files installed to ${CMAKE_INSTALL_DATADIR}/PacketSniffer/demo_pcaps/.\")")
            install(CODE "message(STATUS \"[Install] macOS: license files installed to ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses/.\")")
            install(CODE "message(STATUS \"[Install] macOS: THIRD_PARTY_NOTICES.md installed to ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses/.\")")
        endif()
    elseif(ANDROID)
        # For Android configs files, pcaps demo files and license files are not installed via CMake.
        # settings.ini must be duplicated into android/app/src/main/assets/ and copied to internal storage at runtime.
        # demo pcaps files must be duplicated into android/app/src/main/assets/demo_pcaps/
        # license files must be duplicated into android/app/src/main/assets/licenses/
        message(STATUS "Android build: settings.ini is taken from android/app/src/main/assets/ "
                       "and copied to internal storage at runtime.")
        message(STATUS "Android build: demo pcaps files are taken from android/app/src/main/assets/demo_pcaps/ ")
        install(CODE "message(STATUS \"[Install] Android: config files are provided via assets/, not CMake install.\")")
        install(CODE "message(STATUS \"[Install] Android: demo pcaps files are provided via assets/demo_pcaps/, not CMake install.\")")
        install(CODE "message(STATUS \"[Install] Android: license files are provided via assets/licenses/, not CMake install.\")")
    elseif(UNIX)
        # On Linux and other Unix-like systems
        install(DIRECTORY ${CMAKE_SOURCE_DIR}/config/
            DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/PacketSniffer
            FILES_MATCHING PATTERN "*.ini" PATTERN "*.conf" PATTERN "*.cfg"
        )
        install(DIRECTORY ${CMAKE_SOURCE_DIR}/demo_pcaps/
            DESTINATION ${CMAKE_INSTALL_DATADIR}/PacketSniffer/demo_pcaps
            FILES_MATCHING PATTERN "*.cap" PATTERN "*.pcap" PATTERN "*.pcapng"
        )
        install(DIRECTORY ${CMAKE_SOURCE_DIR}/LICENSES/
            DESTINATION ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses
            FILES_MATCHING PATTERN "*.LICENSE"
        )
        install(FILES ${CMAKE_SOURCE_DIR}/THIRD_PARTY_NOTICES.md
            DESTINATION ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses
        )
        message(STATUS "Linux/Unix build: config files will be installed under ${CMAKE_INSTALL_SYSCONFDIR}/PacketSniffer/.")
        message(STATUS "Linux/Unix build: demo pcaps files will be installed under ${CMAKE_INSTALL_DATADIR}/PacketSniffer/demo_pcaps/.")
        install(CODE "message(STATUS \"[Install] Linux/Unix: config files installed to ${CMAKE_INSTALL_SYSCONFDIR}/PacketSniffer/.\")")
        install(CODE "message(STATUS \"[Install] Linux/Unix: demo pcaps files installed to ${CMAKE_INSTALL_DATADIR}/PacketSniffer/demo_pcaps/.\")")
        install(CODE "message(STATUS \"[Install] Linux/Unix: license files installed to ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses/.\")")
        install(CODE "message(STATUS \"[Install] Linux/Unix: THIRD_PARTY_NOTICES.md installed to ${CMAKE_INSTALL_DATADIR}/PacketSniffer/licenses/.\")")
    endif()
endif()

# Platform-specific extras
if(WIN32)
    # Example: install DLL dependencies if needed
    # install(FILES ${CMAKE_SOURCE_DIR}/thirdparty/some.dll DESTINATION bin)
elseif(APPLE)
    # Example: install macOS-specific resources
    # install(FILES ${CMAKE_SOURCE_DIR}/Info.plist DESTINATION .)
elseif(ANDROID)
    # Install .so into ABI-specific libs folder
    # install(TARGETS PacketSniffer
    #     LIBRARY DESTINATION libs/${ANDROID_ABI}
    # )
elseif(UNIX AND NOT APPLE)
    # Example: install man pages for Linux
    # if(EXISTS "${CMAKE_SOURCE_DIR}/docs/man")
    #     install(DIRECTORY ${CMAKE_SOURCE_DIR}/docs/man/
    #         DESTINATION share/man
    #     )
    # endif()
endif()

target_compile_definitions(PacketSniffer PRIVATE
    $<$<CONFIG:Debug>:DEBUG>
    INSTALL_UNIX_SYSCONFDIR="${CMAKE_INSTALL_FULL_SYSCONFDIR}/PacketSniffer"
    INSTALL_UNIX_DEMOPCAPSDIR="${CMAKE_INSTALL_FULL_DATADIR}/PacketSniffer/demo_pcaps"
    DEV_SYSCONFDIR="$<TARGET_FILE_DIR:PacketSniffer>/config"
    DEV_DEMOPCAPSDIR="$<TARGET_FILE_DIR:PacketSniffer>/demo_pcaps"
)

# Copy settings.ini next to the binary for development purposes (Debug/Release)
add_custom_command(TARGET PacketSniffer POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
            $<TARGET_FILE_DIR:PacketSniffer>/config
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${CMAKE_SOURCE_DIR}/config/settings.ini
            $<TARGET_FILE_DIR:PacketSniffer>/config/settings.ini
)

# Copy demo pcaps files next to the binary for development purposes (Debug/Release)
add_custom_command(TARGET PacketSniffer POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
            $<TARGET_FILE_DIR:PacketSniffer>/demo_pcaps
)
file(GLOB DEMO_PCAPS
    "${CMAKE_SOURCE_DIR}/demo_pcaps/*.cap"
    "${CMAKE_SOURCE_DIR}/demo_pcaps/*.pcap"
    "${CMAKE_SOURCE_DIR}/demo_pcaps/*.pcapng"
)
foreach(pcap ${DEMO_PCAPS})
    add_custom_command(TARGET PacketSniffer POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${pcap}
            $<TARGET_FILE_DIR:PacketSniffer>/demo_pcaps/
    )
endforeach()
