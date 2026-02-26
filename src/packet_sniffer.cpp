#include "packet_sniffer.h"
#include "packet_sniffer_logger.h"

// Default constructor
packet_sniffer::PacketSniffer::PacketSniffer()
	: m_handle(nullptr)
	, m_alldevs(nullptr)
	, m_isNeedStop(false)
{
	m_prev_ts_FromDemoFile.tv_sec = 0;
	m_prev_ts_FromDemoFile.tv_usec = 0;

	m_Settings.SetDefault();

	m_structForPacketHandler.m_ptrPacketSniffer = this;
}

// Destructor
packet_sniffer::PacketSniffer::~PacketSniffer()
{
	Stop();
	pcap_freecode(&m_fp);
	if (m_handle)
	{
		pcap_close(m_handle);
		m_handle = nullptr;
	}
	if (m_alldevs)
	{
		pcap_freealldevs(m_alldevs);
		m_alldevs = nullptr;
	}
}

// Set flag: is PacketSniffer needs to be stopped
void packet_sniffer::PacketSniffer::SetStopFlag(bool par_isNeedStop)
{
	m_isNeedStop.store(par_isNeedStop);
}
// Get flag: is PacketSniffer needs to be stopped
bool packet_sniffer::PacketSniffer::GetStopFlag()
{
	return m_isNeedStop.load();
}

// Check the flag and stop if necessary
void packet_sniffer::PacketSniffer::CheckAndStop()
{
	if (GetStopFlag())
	{
		// If the flag is set directly via SetStopFlag(),
		// then Stop() is guaranteed to be called for pcap_breakloop()
		Stop();
	}
}

// Stop PacketSniffer
void packet_sniffer::PacketSniffer::Stop()
{
	SetStopFlag(true);
	m_InterruptibleSleep.Interrupt();
	if (m_handle)
	{
		pcap_breakloop(m_handle);
	}
}

// Get list of devices
pcap_if_t* packet_sniffer::PacketSniffer::GetAllDevs()
{
	if (m_alldevs)
	{
		return m_alldevs;
	}
	else
	{
		auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
		char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
		if (pcap_findalldevs(&m_alldevs, errbuf) == -1)
		{
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, std::string("PacketSniffer::GetAllDevs(): pcap_findalldevs error: ") + utf8path::AnsiToUtf8(std::string(errbuf)) + std::string("\n"));
			m_alldevs = nullptr;
		}
		if (!m_alldevs)
		{
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error
				, std::string("PacketSniffer::GetAllDevs(): No real interfaces are available (insufficient permissions or none found)\n")
				+ std::string("Note: It is possible to use the [")
				+ m_demoInterfaceName
				+ std::string("] interface\n")
			);
		}
		return m_alldevs;
	}
}

// Get active pcap handle
pcap_t* packet_sniffer::PacketSniffer::GetHandle()
{
	return m_handle;
}

// Get name of the demo interface
const std::string& packet_sniffer::PacketSniffer::GetDemoInterfaceName() noexcept
{
	return m_demoInterfaceName;
}
// Get description of the demo interface
const std::string& packet_sniffer::PacketSniffer::GetDemoInterfaceDesc() noexcept
{
	return m_demoInterfaceDesc;
}
// Get name and description of the demo interface
std::string packet_sniffer::PacketSniffer::GetDemoInterfaceFull()
{
	return GetDemoInterfaceName() + std::string(" - ") + GetDemoInterfaceDesc();
}

// The static callback function required by pcap_loop
void packet_sniffer::PacketSniffer::staticPacketHandler(u_char* par_info, const pcap_pkthdr* par_header, const u_char* par_packet)
{
	auto str = reinterpret_cast<packet_sniffer::structForPacketHandler*>(par_info);

	if (str)
	{
		if (str->m_ptrPacketSniffer)
		{
			str->m_ptrPacketSniffer->PacketHandler(par_info, par_header, par_packet);
		}
	}
}

// Packet handler with stop check
void packet_sniffer::PacketSniffer::PacketHandler(u_char* par_info, const pcap_pkthdr* par_header, const u_char* par_packet)
{
	if (std::get<std::string>(m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value) == m_demoInterfaceName)
	{
		if (std::get<bool>(m_Settings.GetValue(packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL).m_value))
		{
			if (m_prev_ts_FromDemoFile.tv_sec != 0 || m_prev_ts_FromDemoFile.tv_usec != 0)
			{
				long sec = par_header->ts.tv_sec - m_prev_ts_FromDemoFile.tv_sec;
				long usec = par_header->ts.tv_usec - m_prev_ts_FromDemoFile.tv_usec;
				auto delta = std::chrono::microseconds(sec * 1000000 + usec);

				delta = std::chrono::duration_cast<std::chrono::microseconds>(delta);
				if (delta.count() > 0)
				{
					m_InterruptibleSleep.Sleep(delta);
				}
			}
			m_prev_ts_FromDemoFile = par_header->ts;
		}
		else
		{
			auto demoFileDefaultSleep = std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP).m_value);
			if (demoFileDefaultSleep > 0)
			{
				m_InterruptibleSleep.Sleep(std::chrono::milliseconds(demoFileDefaultSleep));
			}
		}
	}

	if (!GetStopFlag())
	{
		m_PacketHandler.PacketHandler(par_info, par_header, par_packet);
	}

	CheckAndStop();
}

// Apply pcap-filter (Berkeley Packet Filter)
void packet_sniffer::PacketSniffer::ApplyFilter(pcap_t* par_handle)
{
	char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
	auto& temp_deviceName = std::get<std::string>(m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value);
	auto& temp_filterExp = std::get<std::string>(m_Settings.GetValue(packet_sniffer_settings::Settings::FILTER_EXTENSION).m_value);

	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	if (par_handle && !temp_filterExp.empty() && !temp_deviceName.empty())
	{
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, "Trying to set a filter: " + temp_filterExp);

		bpf_u_int32 net, mask;

		if (temp_deviceName == m_demoInterfaceName)
		{
			mask = PCAP_NETMASK_UNKNOWN;
		}
		else
		{
			if (pcap_lookupnet(temp_deviceName.c_str(), &net, &mask, errbuf) == -1)
			{
				{
					std::string strErr = std::string("Failed to get network/mask: ") + utf8path::AnsiToUtf8(std::string(errbuf)) + std::string("\n");
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

					auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
					if (levelFlags_General_OLD.m_bIsNeedOutToFile)
					{
						auto levelFlags_General_NEW = levelFlags_General_OLD;
						if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
						{
							levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
						}
						logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
						logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
						logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
					}
				}
				net = 0;
				mask = 0;
			}
		}

		if (pcap_compile(par_handle, &m_fp, temp_filterExp.c_str(), 0, mask) == -1)
		{
			{
				std::string strErr = std::string("pcap_compile error: ") + std::string(pcap_geterr(par_handle)) + std::string("\n");
				logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

				auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
				if (levelFlags_General_OLD.m_bIsNeedOutToFile)
				{
					auto levelFlags_General_NEW = levelFlags_General_OLD;
					if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
					{
						levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
					}
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
				}
			}
			return;
		}

		if (pcap_setfilter(par_handle, &m_fp) == -1)
		{
			{
				std::string strErr = std::string("pcap_setfilter error: ") + std::string(pcap_geterr(par_handle)) + std::string("\n");
				logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

				auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
				if (levelFlags_General_OLD.m_bIsNeedOutToFile)
				{
					auto levelFlags_General_NEW = levelFlags_General_OLD;
					if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
					{
						levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
					}
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
				}
			}
			pcap_freecode(&m_fp);
			return;
		}
		pcap_freecode(&m_fp);

		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, "The filter was set successfully.\n");
	}
}

// Start listening to the selected device/interface
void packet_sniffer::PacketSniffer::StartListening()
{
	SetStopFlag(false);

	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	auto& temp_deviceName = std::get<std::string>(m_Settings.GetValue(packet_sniffer_settings::Settings::DEVICE_NAME).m_value);

	if (temp_deviceName.empty())
	{
		{
			std::string strErr = std::string("Device/Interface not defined\n");
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

			auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
			if (levelFlags_General_OLD.m_bIsNeedOutToFile)
			{
				auto levelFlags_General_NEW = levelFlags_General_OLD;
				if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
				{
					levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
				}
				logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
				logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
				logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
			}
		}
		return;
	}

	std::thread thread_PacketSniffer_Listener([this, temp_deviceName] {
		auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

		auto cfg_ipReassembly = m_PacketHandler.m_ipReassembly.GetConfig();
		cfg_ipReassembly.maxPacketBytes = std::get<unsigned int>(m_Settings.GetValue(packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES).m_value);
		m_PacketHandler.m_ipReassembly.SetConfig(cfg_ipReassembly);

		auto cfg_tcpReassembly = m_PacketHandler.m_tcpReassembly.GetConfig();
		cfg_tcpReassembly.maxStreamBytes = std::get<unsigned int>(m_Settings.GetValue(packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES).m_value);
		m_PacketHandler.m_tcpReassembly.SetConfig(cfg_tcpReassembly);

		m_PacketHandler.m_PayloadOutputConfig.ipPreviewLen = std::get<unsigned int>(m_Settings.GetValue(packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN).m_value);
		m_PacketHandler.m_PayloadOutputConfig.tcpPreviewLen = std::get<unsigned int>(m_Settings.GetValue(packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN).m_value);

		m_PacketHandler.m_PayloadOutputConfig.saveHttp = std::get<bool>(m_Settings.GetValue(packet_sniffer_settings::Settings::OTHER_SAVE_HTTP).m_value);

		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, "Listening on: " + temp_deviceName + std::string("\n"));

		if (temp_deviceName == m_demoInterfaceName)
		{
			std::vector<std::string> demoPcapFilesExt = {
					std::string("*.cap"),
					std::string("*.pcap"),
					std::string("*.pcapng")
			};
			auto demoPcapFiles = utf8path::Utf8Path::FindByPattern(app_paths::AppPaths::GetDemoPcapDir(), demoPcapFilesExt, true, true, false, true);

			utf8path::SortPaths(demoPcapFiles, utf8path::PathInfoComparator::Ascending);
			utf8path::UniquePaths(demoPcapFiles);

			if (!demoPcapFiles.empty())
			{
				m_structForPacketHandler.m_info = "Demo data";

				size_t idx = 0;
				size_t cnt = 0;
				int reprocessings_count_CUR = 0;
				int reprocessings_count_MAX = std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT).m_value);
				while (!GetStopFlag())
				{
					const std::string& demoFile = demoPcapFiles[idx].GetString();

					char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
					pcap_t* handle = pcap_open_offline(demoFile.c_str(), errbuf);
					if (!handle)
					{
						{
							std::string strErr = std::string("Error opening demo pcap file: ") + demoFile + std::string("\n") + utf8path::AnsiToUtf8(std::string(errbuf)) + std::string("\n");
							logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

							auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
							if (levelFlags_General_OLD.m_bIsNeedOutToFile)
							{
								auto levelFlags_General_NEW = levelFlags_General_OLD;
								if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
								{
									levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
								}
								logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
								logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
								logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
							}
						}
						break;
					}
					m_handle = handle;

					ApplyFilter(m_handle);

					{
						std::string strStarting = std::string("Starting playing the demo file: ") + demoFile;
						logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Info, strStarting);

						auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
						if (levelFlags_General_OLD.m_bIsNeedOutToFile)
						{
							auto levelFlags_General_NEW = levelFlags_General_OLD;
							if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info).m_bIsNeedOutToDisplay)
							{
								levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
							}
							logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
							logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strStarting);
							logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
						}
					}

					m_prev_ts_FromDemoFile = { 0, 0 };
					m_PacketHandler.Clear();
					pcap_loop(handle
						, std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT).m_value)
						, staticPacketHandler
						, reinterpret_cast<u_char*>(&m_structForPacketHandler)
					);
					m_prev_ts_FromDemoFile = { 0, 0 };
					m_PacketHandler.Clear();

					pcap_close(handle);
					m_handle = nullptr;

					{
						std::string strEnding = std::string("Ending playing the demo file: ") + demoFile + std::string("\n");
						logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Info, strEnding);

						auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
						if (levelFlags_General_OLD.m_bIsNeedOutToFile)
						{
							auto levelFlags_General_NEW = levelFlags_General_OLD;
							if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info).m_bIsNeedOutToDisplay)
							{
								levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
							}
							logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
							logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strEnding);
							logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
						}
					}

					if (GetStopFlag())
					{
						break;
					}

					cnt = idx + 1;

					if (reprocessings_count_MAX > 0 && cnt == demoPcapFiles.size())
					{
						++reprocessings_count_CUR;
						if (reprocessings_count_CUR == reprocessings_count_MAX)
						{
							break;
						}
					}

					// Move on to the next file (in a circle)
					idx = cnt % demoPcapFiles.size();
				}
			}
			else
			{
				std::string strErr = std::string("No demo pcap files found in ") + app_paths::AppPaths::GetDemoPcapDir().GetString() + std::string("\n");
				logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

				auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
				if (levelFlags_General_OLD.m_bIsNeedOutToFile)
				{
					auto levelFlags_General_NEW = levelFlags_General_OLD;
					if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
					{
						levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
					}
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
				}
			}
		}
		else
		{
			char errbuf[PCAP_ERRBUF_SIZE] = { 0 };
			m_handle = pcap_open_live(temp_deviceName.c_str()
				, std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN).m_value)
				, std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC).m_value)
				, std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS).m_value)
				, errbuf
			);
			if (m_handle)
			{
				ApplyFilter(m_handle);

				// Basic capture cycle
				m_structForPacketHandler.m_info = "";
				m_prev_ts_FromDemoFile = { 0, 0 };
				m_PacketHandler.Clear();
				pcap_loop(m_handle
					, std::get<int>(m_Settings.GetValue(packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT).m_value)
					, staticPacketHandler
					, reinterpret_cast<u_char*>(&m_structForPacketHandler)
				);
				m_prev_ts_FromDemoFile = { 0, 0 };
				m_PacketHandler.Clear();

				pcap_close(m_handle);
				m_handle = nullptr;
			}
			else
			{
				{
					std::string strErr = std::string("Failed to open device: ") + utf8path::AnsiToUtf8(std::string(errbuf[0] ? errbuf : "unknown error")) + std::string("\n");
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);

					auto levelFlags_General_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General);
					if (levelFlags_General_OLD.m_bIsNeedOutToFile)
					{
						auto levelFlags_General_NEW = levelFlags_General_OLD;
						if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error).m_bIsNeedOutToDisplay)
						{
							levelFlags_General_NEW.m_bIsNeedOutToDisplay = false;
						}
						logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_NEW);
						logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, strErr);
						logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::General, levelFlags_General_OLD);
					}
				}
			}
		}

		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General, "Listening is over.");
	});

	if (thread_PacketSniffer_Listener.joinable())
	{
		thread_PacketSniffer_Listener.join();
	}
}
