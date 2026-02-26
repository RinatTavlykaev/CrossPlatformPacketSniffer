# Building Cross-Platform Packet Sniffer

This project uses **CMake 3.10+** (3.21 or newer is recommended for full CMakePresets.json support) and **CMake Presets** for build configuration.

## Prerequisites

### Desktop Platforms
- **Windows**: Install [Npcap SDK](https://npcap.com).
- **Linux**: Install `libpcap-dev` (e.g., `sudo apt install libpcap-dev`).
- **macOS**: Install `libpcap` (e.g., `brew install libpcap`).

### Mobile Platforms
- **Android**: Requires [Android NDK](https://developer.android.com). Set `ANDROID_NDK_HOME` environment variable.
- **iOS**: Requires macOS with **Xcode** installed.

## Build Instructions (Command Line)

The easiest way to build is using CMake Presets defined in `CMakePresets.json`.

### 1. Configure the project
```bash
# Example for Linux with GCC
cmake --preset linux-gcc-debug
```

```bash
# Example for Windows with VS 2022
cmake --preset vs2022-debug
```

### 2. Build the project
```bash
# Example for Linux with GCC
cmake --build --preset build-linux-gcc-debug
```

```bash
# Example for Windows with VS 2022
cmake --build --preset build-vs2022-debug
```

### 3. Install
```bash
# Example for Linux with GCC
cmake --install out/build/linux-gcc-debug --prefix out/install/linux-gcc-debug
```

```bash
# Example for Windows with VS 2022
cmake --install out/build/vs2022-debug --prefix out/install/vs2022-debug
```

## IDE Support
- Visual Studio 2017/2019/2022: Open the folder, and it will automatically detect CMakePresets.json.
- CLion / VS Code: Ensure the CMake plugin is installed.
