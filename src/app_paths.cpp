#include "app_paths.h"

// path to the executable folder (".exe" on Windows, binary on Linux/macOS)
utf8path::Utf8Path app_paths::AppPaths::m_executableDir;
// path to the config folder (for "settings.ini" etc.)
utf8path::Utf8Path app_paths::AppPaths::m_filesDir;
// path to the temp folder (for logs etc.)
utf8path::Utf8Path app_paths::AppPaths::m_cacheDir;
// path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
utf8path::Utf8Path app_paths::AppPaths::m_demoPcapDir;

// Set the path to the config folder (for "settings.ini" etc.)
extern "C" void setConfigPath(const char* path)
{
	if (path)
	{
		app_paths::AppPaths::SetFilesDir(utf8path::Utf8Path(path));
	}
}

// Set the path to the temp folder (for logs etc.)
extern "C" void setCachePath(const char* path)
{
	if (path)
	{
		app_paths::AppPaths::SetCacheDir(utf8path::Utf8Path(path));
	}
}

// Set the  path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
extern "C" void setDemoPcapPath(const char* path)
{
	if (path)
	{
		app_paths::AppPaths::SetDemoPcapDir(utf8path::Utf8Path(path));
	}
}

// Get the path to the config folder (for "settings.ini" etc.)
extern "C" const char* getConfigPath()
{
	static std::string s;
	s = app_paths::AppPaths::GetFilesDir().GetString();
	return s.c_str();
}

// Get the path to the temp folder (for logs etc.)
extern "C" const char* getCachePath()
{
	static std::string s;
	s = app_paths::AppPaths::GetCacheDir().GetString();
	return s.c_str();
}

// Get the path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
extern "C" const char * getDemoPcapPath()
{
	static std::string s;
	s = app_paths::AppPaths::GetDemoPcapDir().GetString();
	return s.c_str();
}


// Initialize the class
void app_paths::AppPaths::Init(const utf8path::Utf8Path& par_exeDir_path
	, const utf8path::Utf8Path& par_filesDir_path
	, const utf8path::Utf8Path& par_cacheDir_path
	, const utf8path::Utf8Path& par_demoPcapDir_path
)
{
	m_executableDir = par_exeDir_path;
	m_filesDir = par_filesDir_path;
	m_cacheDir = par_cacheDir_path;
	m_demoPcapDir = par_demoPcapDir_path;
}

// Get the path to the executable folder (".exe" on Windows, binary on Linux/macOS)
utf8path::Utf8Path app_paths::AppPaths::GetExecutableDir()
{
	return m_executableDir;
}

// Get the path to the config folder (for "settings.ini" etc.)
utf8path::Utf8Path app_paths::AppPaths::GetFilesDir()
{
	return m_filesDir;
}

// Get the path to the temp folder (for logs etc.)
utf8path::Utf8Path app_paths::AppPaths::GetCacheDir()
{
	return m_cacheDir;
}

// Get the path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
utf8path::Utf8Path app_paths::AppPaths::GetDemoPcapDir()
{
	return m_demoPcapDir;
}

// Set the path to the executable folder (".exe" on Windows, binary on Linux/macOS)
void app_paths::AppPaths::SetExecutableDir(const utf8path::Utf8Path& par_exeDir_path)
{
	m_executableDir = par_exeDir_path;
}

// Set the path to the config folder (for "settings.ini" etc.)
void app_paths::AppPaths::SetFilesDir(const utf8path::Utf8Path& par_filesDir_path)
{
	m_filesDir = par_filesDir_path;
}

// Set the path to the temp folder (for logs etc.)
void app_paths::AppPaths::SetCacheDir(const utf8path::Utf8Path& par_cacheDir_path)
{
	m_cacheDir = par_cacheDir_path;
}

// Set the  path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
void app_paths::AppPaths::SetDemoPcapDir(const utf8path::Utf8Path& par_demoPcapDir_path)
{
	m_demoPcapDir = par_demoPcapDir_path;
}
