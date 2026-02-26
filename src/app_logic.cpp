#include "packet_sniffer.h"
#include "packet_sniffer_logger.h"
#include "version.h"

packet_sniffer::PacketSniffer g_PacketSniffer;

// External stop (pressing "Exit" or keys/signal Ctrl+C)
extern "C" void stopPacketSniffer()
{
	g_PacketSniffer.Stop();
}

// Ctrl+C signal handler
static void signalHandler(int signum)
{
	std::cerr << "\nCaught signal " << signum << ", stopping sniffer..." << std::endl;
	stopPacketSniffer();
}

int runAppLogic(int argc, char* argv[])
{
#ifdef _WIN32
	// Configuring the Windows console to use UTF-8
	console_key::AttachConsoleIfNeeded();
#endif
	utf8path::SetUtf8Locale();

	auto exeDir = utf8path::Utf8Path::GetExecutablePath_().GetParentDirectory();
	app_paths::AppPaths::SetExecutableDir(exeDir);

	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
	{
		// Example: Set the initial parameters of the logger
		// Note: Some parameters will be overwritten after calling the "UpdateLoggerSettings()" function.
		/*
		logger.SetMaxFileSize(10 * 1024 * 1024); // 10MB
		*/
		/*
		auto levelFlags_General = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
		levelFlags_General.m_bIsNeedOutToDisplay = true;
		levelFlags_General.m_bIsNeedOutToFile = true;
		logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General);
		*/
		/*
		auto levelFlags_Error = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error);
		levelFlags_Error.m_bIsNeedOutToDisplay = true;
		levelFlags_Error.m_bIsNeedOutToFile = true;
		logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error);
		*/
		/*
		auto levelFlags_Info = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info);
		levelFlags_Info.m_bIsNeedOutToDisplay = true;
		levelFlags_Info.m_bIsNeedOutToFile = true;
		logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info, levelFlags_Info);
		*/
		// !!! Example: Set the initial parameters of the logger
		// !!! Note: Some parameters will be overwritten after calling the "UpdateLoggerSettings()" function.

		logger.Init(app_paths::AppPaths::GetCacheDir());

		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
			, std::string(PROJECT_NAME) + std::string(" version: ") + std::string(PROJECT_VERSION) + std::string("\n")
		);

		auto userIni = app_paths::AppPaths::GetFilesDir() / "settings.ini";
		g_PacketSniffer.m_Settings.LoadFromFile(userIni);
		g_PacketSniffer.m_Settings.UpdateLoggerSettings();

		// Example: SetValue()
		/*
		g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY, true);
		g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE, true);
		g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE, static_cast<unsigned long long>(10485760));
		g_PacketSniffer.m_Settings.UpdateLoggerSettings();
		*/
		// !!! Example: SetValue()
	}

	if (!privilege_check::IsElevated())
	{
#if defined(_WIN32)
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error
			, std::string("Warning: Npcap may require administrator privileges.\n")
			+ std::string("Ensure Npcap is installed in 'WinPcap-compatible mode'.\n")
			, true
		);
#elif defined(__APPLE__) || defined(__linux__)
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error
			, std::string("Warning: Packet capture may require elevated privileges.\n")
			+ std::string("Try running with 'sudo' or configure capabilities:\n")
			+ std::string("  sudo setcap cap_net_raw,cap_net_admin=eip ./PacketSniffer\n")
			, true
		);
#endif
	}

	logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, std::string("libpcap version: ") + std::string(pcap_lib_version()) + std::string("\n"));

	pcap_if_t* alldevs = g_PacketSniffer.GetAllDevs();

	std::string deviceName = std::get<std::string>(g_PacketSniffer.m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value);

#if defined(__ANDROID__) || (defined(__APPLE__) && TARGET_OS_IPHONE)
	// iOS and Android: via argument (from UI)
	if (argc > 1 && argv && argv[1])
	{
		g_PacketSniffer.m_Settings.SetValue(argc, argv);
		g_PacketSniffer.m_Settings.UpdateLoggerSettings();
		deviceName = std::get<std::string>(g_PacketSniffer.m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value);
	}

	if (deviceName.empty())
	{
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, "\nNo interface specified (required on mobile platforms). The default interface is used.\n");
		deviceName = packet_sniffer::PacketSniffer::GetDemoInterfaceName();
	}
#else
	// Desktop: argument or interactive choice
	if (argc > 1 && argv && argv[1])
	{
		g_PacketSniffer.m_Settings.SetValue(argc, argv);
		g_PacketSniffer.m_Settings.UpdateLoggerSettings();
		deviceName = std::get<std::string>(g_PacketSniffer.m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value);
	}
	
	if (deviceName.empty())
	{
		int idx = 1; // start with 1, since demo0 will always be first

		{
			std::ostringstream oss;
			oss << "Available interfaces:" << std::endl;
			oss << " 0: " << packet_sniffer::PacketSniffer::GetDemoInterfaceFull().c_str() << std::endl;
			if (alldevs)
			{
				for (pcap_if_t* d = alldevs; d; d = d->next)
				{
					oss << " " << idx++ << ": " << (d->name ? d->name : "unnamed");
					if (d->description)
					{
						oss << " - " << d->description;
					}
					oss << std::endl;
				}
			}
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, oss.str(), false);
		}

		int choice = 0;

		if (idx < 2)
		{
			// Only demo0 available
		}
		else if (console_key::AttachConsoleIfNeeded())
		{
			std::ostringstream oss;
			oss << "Select interface number (up " << 0 << " to " << (idx - 1) << "): ";
			std::string message = oss.str();

			do
			{
				auto temp_num = console_key::WaitForNumberInput(message);
				if (temp_num)
				{
					choice = temp_num.value();
					if (choice >= 0 && choice < idx)
					{
						break;
					}
				}
			} while (true);
		}
		else
		{
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, "Console input not available. The default interface is used.\n", false);
		}

		if (choice == 0)
		{
			deviceName = packet_sniffer::PacketSniffer::GetDemoInterfaceName();
		}
		else if (alldevs)
		{
			pcap_if_t* sel = alldevs;
			for (int j = 0; j < (choice - 1) && sel; ++j)
			{
				sel = sel->next;
			}
			if (!sel || !sel->name)
			{
				logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, "Invalid selection.");
				pcap_freealldevs(alldevs);
				return 1;
			}
			deviceName = sel->name;
		}
	}
#endif

	if (deviceName != std::get<std::string>(g_PacketSniffer.m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value))
	{
		g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::DEVICE_NAME, deviceName.c_str());
	}

#if !(defined(__ANDROID__) || (defined(__APPLE__) && TARGET_OS_IPHONE))
	// Installing the Ctrl+C handler
	std::signal(SIGINT, signalHandler);

	// Start a thread that waits for any key to be pressed to terminate.
	std::thread stopper([] {
		console_key::WaitForAnyKey("Press any key to exit...\n\n", false);
		stopPacketSniffer();
	});
#endif

	// Example: SetValue()
	/*
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::DEVICE_NAME, std::string("demo0"));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::FILTER_EXTENSION, std::string("tcp port 80"));
	*/
	/*
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN, static_cast<int>(262144));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC, static_cast<int>(1));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS, static_cast<int>(100));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT, static_cast<int>(-1));
	*/
	/*
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL, false);
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP, static_cast<int>(500));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT, static_cast<int>(1));
	*/
	/*
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY, true);
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE, true);
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE, static_cast<unsigned long long>(10485760));
	g_PacketSniffer.m_Settings.UpdateLoggerSettings();
	*/
	/*
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES, static_cast<unsigned int>(2097152));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN, static_cast<unsigned int>(64));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES, static_cast<unsigned int>(8388608));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN, static_cast<unsigned int>(64));
	g_PacketSniffer.m_Settings.SetValue(packet_sniffer_settings::Settings::OTHER_SAVE_HTTP, true);
	*/
	// !!! Example: SetValue()

	g_PacketSniffer.StartListening();

#if !(defined(__ANDROID__) || (defined(__APPLE__) && TARGET_OS_IPHONE))
	if (stopper.joinable())
	{
		if (!g_PacketSniffer.GetStopFlag())
		{
			std::cout << "\nPress any key to exit..." << std::endl;
		}
		stopper.join();
	}
#endif

	return 0;
}
