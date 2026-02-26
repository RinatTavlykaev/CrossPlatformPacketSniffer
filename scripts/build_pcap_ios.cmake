include(ExternalProject)

# iOS SDK and architecture
set(IOS_SDK iphoneos)      # use iphonesimulator if needed
set(IOS_ARCH arm64)        # arm64 for devices

# Query SDK path via xcrun
execute_process(
    COMMAND xcrun --sdk ${IOS_SDK} --show-sdk-path
    OUTPUT_VARIABLE IOS_SDK_PATH
    OUTPUT_STRIP_TRAILING_WHITESPACE
)

# Build libpcap for iOS as a static library
ExternalProject_Add(libpcap_ios
    PREFIX         ${CMAKE_BINARY_DIR}/pcap_build
    GIT_REPOSITORY https://github.com/the-tcpdump-group/libpcap.git
    GIT_TAG        libpcap-1.10.5
    UPDATE_COMMAND ""
    CONFIGURE_COMMAND
        CC=$(xcrun --sdk ${IOS_SDK} clang)
        CFLAGS="-isysroot ${IOS_SDK_PATH} -arch ${IOS_ARCH} -miphoneos-version-min=12.0 -fPIC -O2 -fembed-bitcode"
        LDFLAGS="-isysroot ${IOS_SDK_PATH} -arch ${IOS_ARCH}"
        ./configure --host=aarch64-apple-darwin --with-pcap=bpf --disable-shared --enable-static --prefix=/
    BUILD_COMMAND   make
    INSTALL_COMMAND make install DESTDIR=${CMAKE_BINARY_DIR}/pcap_build
    BUILD_IN_SOURCE 1
)
