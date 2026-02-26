# Cross-Platform Packet Sniffer

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![C++ Standard: 17](https://img.shields.io/badge/C%2B%2B-17-00599C%253Flogo%253Dcplusplus%2526logoColor%253Dwhite)](https://en.cppreference.com)
[![Platforms: Windows | Linux | macOS | iOS | Android](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20iOS%20%7C%20Android-blue)](#)

A powerful, `cross-platform packet sniffer` that supports `Windows`, `Linux`, `macOS`, `iOS`, and `Android`. Built with **C++17** and **CMake**, it offers deep packet inspection, real-time analysis, and advanced reassembly capabilities.

## Key Features

*   **Multi-Platform Engine:** Native support for Windows (Npcap), Linux (libpcap), macOS (libpcap), iOS (Xcode), and Android (NDK).
*   **Mobile Ready:** Native iOS and Android apps with interface selection and packet analysis.
*   **Deep Packet Inspection (DPI):** 
    *   **L2/L3/L4 Parsing:** Ethernet, VLAN, IPv4/IPv6, TCP, UDP, ICMP, SCTP, and ARP.
    *   **L7 Protocol Analysis:** DNS (labels compression support), DHCPv4/v6, HTTP, and TLS SNI detection.
*   **Advanced Reassembly:**
    *   Full **IP fragmentation** reassembly.
    *   Robust **TCP stream reassembly** for data integrity analysis.
*   **Payload Decompression:** Integrated support for **Gzip**, **Deflate**, and **Brotli** for analyzing compressed HTTP traffic (with `chunked transfer decoding`).
*   **Protocol Detection:** Automatic HTTP request/response, TLS ClientHello SNI extraction, SMTP/FTP/SSH banners.
*   **Wi-Fi Analysis:** 802.11 frame parsing including Beacon/Probe frames with SSID, channel, and supported rates.
*   **Demo Mode:** Ability to simulate network traffic by reading `.pcap`, `.pcapng`, and `.cap` files.
*   **Thread-Safe Logging:** Multi-level logging with file rotation and UTF-8 support.
*   **Highly Configurable:** Fine-tune capture parameters (Snaplen, Promiscuous mode, BPF filters) via `settings.ini` (with `command-line overrides`).

## Project Structure

*   `/src`, `/include`: Core C++ logic and protocol handlers. Platform-specific bridges and UI (Java/JNI, Objective-C++).
*   `/scripts`: Automated CMake build scripts for mobile libpcap cross-compilation (`iOS`, `Android`).
*   `/third_party_libraries`: Integrated dependencies (`zlib`, `brotli`).

## Prerequisites

| OS | Requirement |
| :--- | :--- |
| **Windows** | [Npcap SDK](https://npcap.com) (Install in WinPcap-compatible mode) |
| **Linux** | `libpcap-dev` package |
| **macOS** | System libpcap or `brew install libpcap` |
| **iOS** | Xcode 12+ |
| **Android** | Android NDK 23+ |

For `Android` and `iOS`, the project automatically builds a static version of libpcap using the scripts in `/scripts`.

## Build Requirements

- **CMake 3.10+** (3.21 or newer is recommended for full CMakePresets.json support).
- **C++17 compiler** (GCC 8+, Clang 5+, MSVC 2017+).

## IDE Support
- Visual Studio 2017/2019/2022: Open the folder, and it will automatically detect `CMakePresets.json`.
- CLion / VS Code: Ensure the CMake plugin is installed.

## Quick Start

Clone and build
```bash
git clone https://github.com/RinatTavlykaev/CrossPlatformPacketSniffer.git
cd CrossPlatformPacketSniffer
cmake --preset vs2022-release  # or linux-gcc-release, macos-clang-release, etc.
cmake --build --preset build-vs2022-release
```

Run (may need sudo/admin)
```bash
./out/build/vs2022-release/Release/PacketSniffer
```

## Usage

Desktop (Windows/Linux/macOS)
```bash
# Interactive device selection
./PacketSniffer
```

```bash
# Specify interface and filter
./PacketSniffer -deviceName eth0 -filterExt "tcp port 80"
```

iOS: `Build Xcode project, select interface in UI`.

Android: `Build APK, grant network permissions, select interface in UI`.

## Configure

- Edit config/settings.ini to set your interface and filters.
- Use command-line arguments (-deviceName eth0, -filterExt "tcp port 80", etc.).

## License

MIT License - see `LICENSE` file for details. Third-party notices in `THIRD_PARTY_NOTICES.md`.

## Ethical Use and Disclaimer

This tool is intended strictly for educational and legitimate network diagnostic purposes. The author is not responsible for any damage or illegal activity caused by the misuse of this software. Always ensure you have explicit permission before monitoring network traffic in any environment.

## Contributing

Contributions welcome!
