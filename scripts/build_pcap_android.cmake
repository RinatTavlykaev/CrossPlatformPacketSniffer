include(ExternalProject)

# Configure Android cross-compile parameters
# API level 23+ (Android 6.0)
set(ANDROID_API 23)
# Target ABI (libpcap is architecture-specific)
set(ANDROID_ABI arm64-v8a)
# Target triple
set(ANDROID_TRIPLE aarch64-linux-android)

# Determine NDK host tag based on the build host
# Possible tags: linux-x86_64, darwin-x86_64, darwin-arm64, windows-x86_64
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
    set(ANDROID_HOST_TAG linux-x86_64)
elseif(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin")
    if(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "arm64")
        set(ANDROID_HOST_TAG darwin-arm64)
    else()
        set(ANDROID_HOST_TAG darwin-x86_64)
    endif()
elseif(CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
    set(ANDROID_HOST_TAG windows-x86_64)
else()
    message(FATAL_ERROR "Unsupported host system for Android NDK toolchain")
endif()

# NDK toolchain prefix
set(TOOLCHAIN_PREFIX "${ANDROID_NDK}/toolchains/llvm/prebuilt/${ANDROID_HOST_TAG}")
set(SYSROOT "${TOOLCHAIN_PREFIX}/sysroot")
set(CC "${TOOLCHAIN_PREFIX}/bin/${ANDROID_TRIPLE}${ANDROID_API}-clang")

# Build libpcap from official repo into CMAKE_BINARY_DIR/pcap_build
ExternalProject_Add(libpcap_android
    PREFIX         ${CMAKE_BINARY_DIR}/pcap_build
    GIT_REPOSITORY https://github.com/the-tcpdump-group/libpcap.git
    GIT_TAG        libpcap-1.10.5
    UPDATE_COMMAND ""
    CONFIGURE_COMMAND
        CC=${CC}
        CFLAGS="--sysroot=${SYSROOT} -fPIC -O2"
        LDFLAGS="--sysroot=${SYSROOT}"
        ./configure --host=${ANDROID_TRIPLE} --with-pcap=linux --disable-shared --enable-static --prefix=/
    BUILD_COMMAND   make
    INSTALL_COMMAND make install DESTDIR=${CMAKE_BINARY_DIR}/pcap_build
    BUILD_IN_SOURCE 1
)
