#include <atomic>

#include "app_paths.h"

// Fill in the paths for the application
void FillAppPaths();
// Unix-like systems: Find path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
utf8path::Utf8Path FindUnixDemoPcapDir();

int runAppLogic(int argc, char* argv[]);

int main(int argc, char* argv[])
{
	FillAppPaths();

    return runAppLogic(argc, argv);
}

// Fill in the paths for the application
void FillAppPaths()
{
	auto exeDir = utf8path::Utf8Path::GetExecutablePath_().GetParentDirectory();

#if defined(_WIN32)
	// Windows
	auto filesDir = exeDir / "config";
	auto cacheDir = exeDir / "temp";
	auto demoPcapDir = exeDir / "demo_pcaps";
#elif defined(__APPLE__)
	// macOS
	const char* homeEnv = getenv("HOME");
	std::filesystem::path home = homeEnv ? std::filesystem::path(homeEnv) : std::filesystem::path(".");
	auto filesDir = utf8path::Utf8Path(home / "Library" / "Application Support" / "PacketSniffer_Config");
	auto cacheDir = utf8path::Utf8Path(home / "Library" / "Caches" / "PacketSniffer_Caches");
	auto demoPcapDir = FindUnixDemoPcapDir();
#else
	// Linux/Unix
	const char* homeEnv = getenv("HOME");
	std::filesystem::path home = homeEnv ? std::filesystem::path(homeEnv) : std::filesystem::path(".");
	auto filesDir = utf8path::Utf8Path(home / ".config" / "PacketSniffer_Config");
	auto cacheDir = utf8path::Utf8Path(home / ".cache" / "PacketSniffer_Caches");
	auto demoPcapDir = FindUnixDemoPcapDir();
#endif

	// Create directories if necessary
	if (!filesDir.IsExists())
	{
		filesDir.CreateDirectories();
	}
	if (!cacheDir.IsExists())
	{
		cacheDir.CreateDirectories();
	}

	// Path to the config folder (for "settings.ini" etc.)
	app_paths::AppPaths::SetFilesDir(filesDir);
	// Path to the temp folder (for logs etc.)
	app_paths::AppPaths::SetCacheDir(cacheDir);
	// Path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
	app_paths::AppPaths::SetDemoPcapDir(demoPcapDir);

	// Path to user "settings.ini"
	auto userIni = filesDir / "settings.ini";

	if (!userIni.IsExists())
	{
#if defined(_WIN32)
		// On Windows: There is no template to copy. The application will create a default file automatically.
#else
		// On Linux/macOS: If there is no settings file, copy it from the template
		std::vector<utf8path::Utf8Path> path_ini = {
			utf8path::Utf8Path(std::string(INSTALL_UNIX_SYSCONFDIR)) / "settings.ini", // Possible IntelliSense warning, compiles fine
			utf8path::Utf8Path(std::string(DEV_SYSCONFDIR)) / "settings.ini"           // Possible IntelliSense warning, compiles fine
		};

		try
		{
			for (auto& it : path_ini)
			{
				if (it.IsExists())
				{
					it.CopyTo(userIni);
					break;
				}
			}
		}
		catch (const std::exception& e)
		{
#if defined(DEBUG) || defined(_DEBUG)
			fprintf(stderr, "Error copying default settings.ini: %s\n", e.what());
#endif
		}
#endif
	}
}

// Unix-like systems: Find path to the folder with demo pcap files (".cap", ".pcap" or ".pcapng")
utf8path::Utf8Path FindUnixDemoPcapDir()
{
	auto demoPcapDir = utf8path::Utf8Path();

	std::vector<utf8path::Utf8Path> path_demoPcap = {
			utf8path::Utf8Path(std::string(INSTALL_UNIX_DEMOPCAPSDIR)), // Possible IntelliSense warning, compiles fine
			utf8path::Utf8Path(std::string(DEV_DEMOPCAPSDIR))           // Possible IntelliSense warning, compiles fine
	};
	for (auto& it : path_demoPcap)
	{
		if (it.IsExists())
		{
			std::vector<std::string> demoPcapFilesExt = {
				std::string("*.cap"),
				std::string("*.pcap"),
				std::string("*.pcapng")
			};
			auto list_files = utf8path::Utf8Path::FindByPattern(it, demoPcapFilesExt, true, true, false, true);
			if (!list_files.empty())
			{
				demoPcapDir = it;
				break;
			}
		}
	}

	return demoPcapDir;
}
