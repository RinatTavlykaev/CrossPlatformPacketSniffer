# Find libpcap / WinPcap / Npcap
# Exports:
#   PCAP_INCLUDE_DIRS
#   PCAP_LIBRARIES

include(FindPackageHandleStandardArgs)

if(WIN32)
    # If NPCAP_SDK_DIR is provided
    if(DEFINED ENV{NPCAP_SDK_DIR})
        set(_NPCAP_DIR $ENV{NPCAP_SDK_DIR})
        set(PCAP_INCLUDE_DIRS "${_NPCAP_DIR}/Include")
        if(CMAKE_SIZEOF_VOID_P EQUAL 8)
            set(PCAP_LIBRARIES
                "${_NPCAP_DIR}/Lib/x64/wpcap.lib"
                "${_NPCAP_DIR}/Lib/x64/Packet.lib"
                "Ws2_32"
            )
        else()
            set(PCAP_LIBRARIES
                "${_NPCAP_DIR}/Lib/wpcap.lib"
                "${_NPCAP_DIR}/Lib/Packet.lib"
                "Ws2_32"
            )
        endif()
    else()
        # Fallback: attempt to find headers and libs on PATH / standard locations
        find_path(PCAP_INCLUDE_DIRS pcap.h)
        find_library(_WPCAP_LIB wpcap)
        find_library(_PACKET_LIB Packet)
        if(_WPCAP_LIB AND _PACKET_LIB)
            set(PCAP_LIBRARIES ${_WPCAP_LIB} ${_PACKET_LIB} Ws2_32)
        endif()
    endif()

elseif(ANDROID)
    # ExternalProject installs here
    set(PCAP_INCLUDE_DIRS "${CMAKE_BINARY_DIR}/pcap_build/include")
    set(PCAP_LIBRARIES "${CMAKE_BINARY_DIR}/pcap_build/lib/libpcap.a")

elseif(APPLE)
    # Detect iOS vs macOS via SDK if available
    set(_IOS_DETECTED FALSE)
    if(DEFINED CMAKE_OSX_SYSROOT)
        string(TOLOWER "${CMAKE_OSX_SYSROOT}" _osx_sr_lower)
        if(_osx_sr_lower MATCHES "iphoneos" OR _osx_sr_lower MATCHES "iphonesimulator")
            set(_IOS_DETECTED TRUE)
        endif()
    endif()

    if(_IOS_DETECTED)
        # ExternalProject installs here
        set(PCAP_INCLUDE_DIRS "${CMAKE_BINARY_DIR}/pcap_build/include")
        set(PCAP_LIBRARIES "${CMAKE_BINARY_DIR}/pcap_build/lib/libpcap.a")
    else()
        # macOS desktop: prefer pkg-config, then fallback to manual search
        find_package(PkgConfig)
        if(PkgConfig_FOUND)
            pkg_check_modules(PC_PCAP QUIET pcap)
            if(PC_PCAP_FOUND)
                set(PCAP_INCLUDE_DIRS ${PC_PCAP_INCLUDE_DIRS})
                set(PCAP_LIBRARIES ${PC_PCAP_LIBRARIES})
            endif()
        endif()

        if(NOT PC_PCAP_FOUND)
            # Common locations, including Homebrew on Apple Silicon
            find_path(PCAP_INCLUDE_DIRS pcap.h
                /usr/include
                /usr/local/include
                /opt/local/include
                /opt/homebrew/include
            )
            find_library(PCAP_LIBRARIES pcap
                /usr/lib
                /usr/local/lib
                /opt/local/lib
                /opt/homebrew/lib
            )
        endif()
    endif()

else()
    # Linux and other UNIX: prefer pkg-config, then fallback
    find_package(PkgConfig)
    if(PkgConfig_FOUND)
        pkg_check_modules(PC_PCAP QUIET pcap)
        if(PC_PCAP_FOUND)
            set(PCAP_INCLUDE_DIRS ${PC_PCAP_INCLUDE_DIRS})
            set(PCAP_LIBRARIES ${PC_PCAP_LIBRARIES})
        endif()
    endif()

    if(NOT PC_PCAP_FOUND)
        # Add common multiarch library directories
        find_path(PCAP_INCLUDE_DIRS pcap.h
            /usr/include
            /usr/local/include
            /opt/local/include
        )
        find_library(PCAP_LIBRARIES pcap
            /usr/lib
            /usr/local/lib
            /opt/local/lib
            /usr/lib/x86_64-linux-gnu
            /usr/lib/aarch64-linux-gnu
            /usr/lib/arm-linux-gnueabihf
        )
    endif()
endif()

find_package_handle_standard_args(PCAP
    REQUIRED_VARS PCAP_INCLUDE_DIRS PCAP_LIBRARIES
)

mark_as_advanced(PCAP_INCLUDE_DIRS PCAP_LIBRARIES)
