#pragma once
#ifndef APP_PATHS_H
#define APP_PATHS_H

#include "utf8path.h"

// C-Interface for Bridges (Android/iOS)
extern "C"
{
	// Set the path to the config folder (for "settings.ini" etc.)
	void setConfigPath(const char* path);
	// Set the path to the temp folder (for logs etc.)
	void setCachePath(const char* path);
	// Set the  path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
	void setDemoPcapPath(const char* path);
	// Get the path to the config folder (for "settings.ini" etc.)
	const char* getConfigPath();
	// Get the path to the temp folder (for logs etc.)
	const char* getCachePath();
	// Get the path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
	const char* getDemoPcapPath();
}

namespace app_paths
{
	// Class for storing application paths (executable folder, settings folder, cache folder)
	class AppPaths
	{
	public:
		// Initialize the class
		static void Init(const utf8path::Utf8Path& par_exeDir_path
			, const utf8path::Utf8Path& par_filesDir_path
			, const utf8path::Utf8Path& par_cacheDir_path
			, const utf8path::Utf8Path& par_demoPcapDir_path
		);

		// Get the path to the executable folder (".exe" on Windows, binary on Linux/macOS)
		static utf8path::Utf8Path GetExecutableDir();
		// Get the path to the config folder (for "settings.ini" etc.)
		static utf8path::Utf8Path GetFilesDir();
		// Get the path to the temp folder (for logs etc.)
		static utf8path::Utf8Path GetCacheDir();
		// Get the path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
		static utf8path::Utf8Path GetDemoPcapDir();

		// Set the path to the executable folder (".exe" on Windows, binary on Linux/macOS)
		static void SetExecutableDir(const utf8path::Utf8Path& par_exeDir_path);
		// Set the path to the config folder (for "settings.ini" etc.)
		static void SetFilesDir(const utf8path::Utf8Path& par_filesDir_path);
		// Set the path to the temp folder (for logs etc.)
		static void SetCacheDir(const utf8path::Utf8Path& par_cacheDir_path);
		// Set the  path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
		static void SetDemoPcapDir(const utf8path::Utf8Path& par_demoPcapDir_path);

	private:
		// path to the executable folder (".exe" on Windows, binary on Linux/macOS)
		static utf8path::Utf8Path m_executableDir;
		// path to the config folder (for "settings.ini" etc.)
		static utf8path::Utf8Path m_filesDir;
		// path to the temp folder (for logs etc.)
		static utf8path::Utf8Path m_cacheDir;
		// path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
		static utf8path::Utf8Path m_demoPcapDir;
	};
}

#endif // !APP_PATHS_H
