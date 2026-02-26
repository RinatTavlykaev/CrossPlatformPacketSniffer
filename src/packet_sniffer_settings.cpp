#include <fstream>
#include <sstream>
#include <limits>

#include "packet_sniffer_settings.h"
#include "packet_sniffer_logger.h"

const char* packet_sniffer_settings::to_string(SettingsSections par_SettingsSections)
{
	switch (par_SettingsSections)
	{
	case packet_sniffer_settings::SettingsSections::PACKET_FILTER:
		return "[PACKET_FILTER]";
	case packet_sniffer_settings::SettingsSections::DEMO:
		return "[DEMO]";
	case packet_sniffer_settings::SettingsSections::LOG:
		return "[LOG]";
	case packet_sniffer_settings::SettingsSections::OTHER:
		return "[OTHER]";
	default:
		throw std::runtime_error("packet_sniffer_settings::SettingsSections: UNKNOWN");
	}
}

const char* packet_sniffer_settings::to_string(Settings par_Settings)
{
	switch (par_Settings)
	{
	case packet_sniffer_settings::Settings::DEVICE_NAME:
		return "-deviceName";
	case packet_sniffer_settings::Settings::FILTER_EXTENSION:
		return "-filterExt";
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN:
		return "-pcapOpenLiveSnaplen";
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC:
		return "-pcapOpenLivePromisc";
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS:
		return "-pcapOpenLiveToMs";
	case packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT:
		return "-pcapLoopPacketCount";
	case packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL:
		return "-demoFileIsUseTimeVal";
	case packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP:
		return "-demoFileDefaultSleep";
	case packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT:
		return "-demoFileReprocessingsCount";
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY:
		return "-logInfoIsNeedOutToDisplay";
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE:
		return "-logInfoIsNeedOutToFile";
	case packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE:
		return "-logMaxFileSize";
	case packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES:
		return "-otherIpMaxPacketBytes";
	case packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN:
		return "-otherIpPreviewLen";
	case packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES:
		return "-otherTcpMaxStreamBytes";
	case packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN:
		return "-otherTcpPreviewLen";
	case packet_sniffer_settings::Settings::OTHER_SAVE_HTTP:
		return "-otherSaveHTTP";
	default:
		throw std::runtime_error("to_string(packet_sniffer_settings::Settings): UNKNOWN");
	}
}

// Get section for setting
packet_sniffer_settings::SettingsSections packet_sniffer_settings::PacketSnifferSettings::GetSectionForSetting(Settings par_Settings)
{
	switch (par_Settings)
	{
	case packet_sniffer_settings::Settings::DEVICE_NAME:
		return packet_sniffer_settings::SettingsSections::PACKET_FILTER;
	case packet_sniffer_settings::Settings::FILTER_EXTENSION:
		return packet_sniffer_settings::SettingsSections::PACKET_FILTER;
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN:
		return packet_sniffer_settings::SettingsSections::PACKET_FILTER;
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC:
		return packet_sniffer_settings::SettingsSections::PACKET_FILTER;
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS:
		return packet_sniffer_settings::SettingsSections::PACKET_FILTER;
	case packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT:
		return packet_sniffer_settings::SettingsSections::PACKET_FILTER;
	case packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL:
		return packet_sniffer_settings::SettingsSections::DEMO;
	case packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP:
		return packet_sniffer_settings::SettingsSections::DEMO;
	case packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT:
		return packet_sniffer_settings::SettingsSections::DEMO;
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY:
		return packet_sniffer_settings::SettingsSections::LOG;
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE:
		return packet_sniffer_settings::SettingsSections::LOG;
	case packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE:
		return packet_sniffer_settings::SettingsSections::LOG;
	case packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES:
		return packet_sniffer_settings::SettingsSections::OTHER;
	case packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN:
		return packet_sniffer_settings::SettingsSections::OTHER;
	case packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES:
		return packet_sniffer_settings::SettingsSections::OTHER;
	case packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN:
		return packet_sniffer_settings::SettingsSections::OTHER;
	case packet_sniffer_settings::Settings::OTHER_SAVE_HTTP:
		return packet_sniffer_settings::SettingsSections::OTHER;
	default:
		throw std::runtime_error("GetSectionForSetting(packet_sniffer_settings::Settings): UNKNOWN");
	}
}

// Get note for setting
const char* packet_sniffer_settings::PacketSnifferSettings::GetNoteForSetting(Settings par_Settings)
{
	switch (par_Settings)
	{
	case packet_sniffer_settings::Settings::DEVICE_NAME:
		return "# Device/Interface name. If not specified, it is selected in the application.";
	case packet_sniffer_settings::Settings::FILTER_EXTENSION:
		return "# Pcap-filter (Berkeley Packet Filter). For example: tcp port 80, port 443, udp etc.";
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN:
		return "# The maximum length (in bytes) of each captured packet. If the packet is longer, it will be truncated.\n# A value of 262144 should be sufficient for most devices, but D-Bus devices require a value of 128MB (128*1024*1024).";
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC:
		return "# Capture mode:\n# 1 - enable promiscuous mode(the card accepts all packets, not just those addressed to it).\n# 0 - normal mode(only packets addressed to the interface).";
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS:
		return "# Packet buffering timeout in milliseconds.\n# Determines how long the library will wait before returning collected packets.\n# If 0, the return will occur immediately(without delay).\n# If -1, the timeout is disabled(waiting until the buffer is full).";
	case packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT:
		return "# Number of packets to process. A value of -1 is equivalent to infinity.";
	case packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL:
		return "# Flag: true - use packet time (read from demo files); false - no.";
	case packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP:
		return "# Number of milliseconds after which the next packet will be read from the file.\n# Note: Used if -demoFileIsUseTimeVal=false";
	case packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT:
		return "# Number of reprocessings of demo files. A value of -1 is equivalent to infinity.";
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY:
		return "# Flag: true - outputting packet information to the screen; false - no.";
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE:
		return "# Flag: true - outputting packet information to a file; false - no.";
	case packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE:
		return "# Log file size limit (in bytes).\n# For example: 10 megabytes = 10*1024*1024 = 10485760 bytes.\n# Note: If the specified value is exceeded, a new log file will be created.";
	case packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES:
		return "# Maximum allowed reassembled packet size (for IP reassembly; in bytes).\n# For example: 2 megabytes = 2*1024*1024 = 2097152 bytes.";
	case packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN:
		return "# Preview size (for IP payload; number of first characters).\n# For example: 64 = first 64 characters.\n# Note: If the value is 0, no preview is required.";
	case packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES:
		return "# Maximum contiguous buffer per direction (for TCP reassembly; in bytes).\n# For example: 8 megabytes = 8*1024*1024 = 8388608 bytes.";
	case packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN:
		return "# Preview size (for TCP payload; number of first characters).\n# For example: 64 = first 64 characters.\n# Note: If the value is 0, no preview is required.";
	case packet_sniffer_settings::Settings::OTHER_SAVE_HTTP:
		return "# Flag: true - save HTTP Request/Response; false - no.";
	default:
		throw std::runtime_error("GetNoteForSetting(packet_sniffer_settings::Settings): UNKNOWN");
	}
}

// Get default value for setting
packet_sniffer_settings::SettingsParamEntry packet_sniffer_settings::PacketSnifferSettings::GetDefaultValueForSetting(Settings par_Settings)
{
	switch (par_Settings)
	{
	case packet_sniffer_settings::Settings::DEVICE_NAME:
		return packet_sniffer_settings::SettingsParamEntry(std::string(""), std::string(""));
	case packet_sniffer_settings::Settings::FILTER_EXTENSION:
		return packet_sniffer_settings::SettingsParamEntry(std::string(""), std::string(""));
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN:
		return packet_sniffer_settings::SettingsParamEntry(std::string("262144"), static_cast<int>(262144));
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC:
		return packet_sniffer_settings::SettingsParamEntry(std::string("1"), static_cast<int>(1));
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS:
		return packet_sniffer_settings::SettingsParamEntry(std::string("100"), static_cast<int>(100));
	case packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT:
		return packet_sniffer_settings::SettingsParamEntry(std::string("-1"), static_cast<int>(-1));
	case packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL:
		return packet_sniffer_settings::SettingsParamEntry(std::string("false"), false);
	case packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP:
		return packet_sniffer_settings::SettingsParamEntry(std::string("500"), static_cast<int>(500));
	case packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT:
		return packet_sniffer_settings::SettingsParamEntry(std::string("1"), static_cast<int>(1));
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY:
		return packet_sniffer_settings::SettingsParamEntry(std::string("true"), true);
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE:
		return packet_sniffer_settings::SettingsParamEntry(std::string("true"), true);
	case packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE:
		return packet_sniffer_settings::SettingsParamEntry(std::string("10485760"), static_cast<unsigned long long>(10485760));
	case packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES:
		return packet_sniffer_settings::SettingsParamEntry(std::string("2097152"), static_cast<unsigned int>(2097152));
	case packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN:
		return packet_sniffer_settings::SettingsParamEntry(std::string("64"), static_cast<unsigned int>(64));
	case packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES:
		return packet_sniffer_settings::SettingsParamEntry(std::string("8388608"), static_cast<unsigned int>(8388608));
	case packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN:
		return packet_sniffer_settings::SettingsParamEntry(std::string("64"), static_cast<unsigned int>(64));
	case packet_sniffer_settings::Settings::OTHER_SAVE_HTTP:
		return packet_sniffer_settings::SettingsParamEntry(std::string("true"), true);
	default:
		throw std::runtime_error("GetDefaultValueForSetting(packet_sniffer_settings::Settings): UNKNOWN");
	}
}

// Get Settings data type
packet_sniffer_settings::SettingsDataType packet_sniffer_settings::PacketSnifferSettings::GetSettingsDataType(Settings par_Settings)
{
	switch (par_Settings)
	{
	case packet_sniffer_settings::Settings::DEVICE_NAME:
		return packet_sniffer_settings::SettingsDataType::STRING_DATA_TYPE;
	case packet_sniffer_settings::Settings::FILTER_EXTENSION:
		return packet_sniffer_settings::SettingsDataType::STRING_DATA_TYPE;
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN:
		return packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC:
		return packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS:
		return packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT:
		return packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::DEMO_FILE_IS_USE_TIME_VAL:
		return packet_sniffer_settings::SettingsDataType::BOOL_DATA_TYPE;
	case packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP:
		return packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT:
		return packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY:
		return packet_sniffer_settings::SettingsDataType::BOOL_DATA_TYPE;
	case packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE:
		return packet_sniffer_settings::SettingsDataType::BOOL_DATA_TYPE;
	case packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE:
		return packet_sniffer_settings::SettingsDataType::UNSIGNED_LONG_LONG_DATA_TYPE;
	case packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES:
		return packet_sniffer_settings::SettingsDataType::UNSIGNED_INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::OTHER_IP_PREVIEW_LEN:
		return packet_sniffer_settings::SettingsDataType::UNSIGNED_INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES:
		return packet_sniffer_settings::SettingsDataType::UNSIGNED_INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::OTHER_TCP_PREVIEW_LEN:
		return packet_sniffer_settings::SettingsDataType::UNSIGNED_INT_DATA_TYPE;
	case packet_sniffer_settings::Settings::OTHER_SAVE_HTTP:
		return packet_sniffer_settings::SettingsDataType::BOOL_DATA_TYPE;
	default:
		throw std::runtime_error("GetSettingsDataType(packet_sniffer_settings::Settings): UNKNOWN");
	}
}

// Default constructor
packet_sniffer_settings::PacketSnifferSettings::PacketSnifferSettings()
{
	SetDefault();

	for (int i = 0; i < packet_sniffer_settings::g_Settings_COUNT; ++i)
	{
		auto temp_setting_CUR = static_cast<packet_sniffer_settings::Settings>(i);
		m_settingsName.insert(std::pair<std::string, Settings>(to_string(temp_setting_CUR), temp_setting_CUR));
	}
}

// Set default value for setting
void packet_sniffer_settings::PacketSnifferSettings::SetDefault()
{
	m_settings.clear();

	for (int i = 0; i < packet_sniffer_settings::g_SettingsSections_COUNT; ++i)
	{
		auto temp_section_CUR = static_cast<packet_sniffer_settings::SettingsSections>(i);
		auto it = m_settings.insert(std::pair<SettingsSections, std::map<Settings, SettingsParamEntry>>(temp_section_CUR, std::map<Settings, SettingsParamEntry>()));
		for (int j = 0; j < packet_sniffer_settings::g_Settings_COUNT; ++j)
		{
			auto temp_setting_CUR = static_cast<packet_sniffer_settings::Settings>(j);
			if (temp_section_CUR == PacketSnifferSettings::GetSectionForSetting(temp_setting_CUR))
			{
				it.first->second.insert(std::pair<Settings, SettingsParamEntry>(temp_setting_CUR, PacketSnifferSettings::GetDefaultValueForSetting(temp_setting_CUR)));
			}
		}
	}
}

// Set setting value
void packet_sniffer_settings::PacketSnifferSettings::SetValue(Settings par_Settings, const char* par_value)
{
	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	if (par_value)
	{
		SettingsParamEntry temp_SettingsParamEntry;
		if (CheckValue(par_Settings, par_value, temp_SettingsParamEntry))
		{
			m_settings[PacketSnifferSettings::GetSectionForSetting(par_Settings)][par_Settings] = temp_SettingsParamEntry;
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
				, std::string("Set the setting value: ")
				+ std::string(to_string(par_Settings))
				+ std::string("=")
				+ temp_SettingsParamEntry.m_rawText
			);
		}
		else
		{
			std::string s_err = "PacketSnifferSettings::SetValue(): incorrect value => ";
			s_err += to_string(par_Settings);
			s_err += "=";
			s_err += par_value;
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, s_err);
			throw std::runtime_error(s_err.c_str());
		}
	}
	else
	{
		std::string s_err = "PacketSnifferSettings::SetValue(): incorrect value => ";
		s_err += to_string(par_Settings);
		s_err += "=\"no value for parameter\"";
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, s_err);
		throw std::runtime_error(s_err.c_str());
	}
}

// Set setting value
// Note: parsing command-line arguments
void packet_sniffer_settings::PacketSnifferSettings::SetValue(int argc, char* argv[])
{
	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	for (int i = 0; i < argc; ++i)
	{
		int temp_iSettings = GetSettingsByName(argv[i]);
		if (temp_iSettings >= 0 && temp_iSettings < packet_sniffer_settings::g_Settings_COUNT)
		{
			packet_sniffer_settings::Settings temp_Settings_CUR = static_cast<packet_sniffer_settings::Settings>(temp_iSettings);

			int i_next = i + 1;
			if (i_next < argc)
			{
				SettingsParamEntry temp_SettingsParamEntry;
				if (CheckValue(temp_Settings_CUR, argv[i_next], temp_SettingsParamEntry))
				{
					m_settings[PacketSnifferSettings::GetSectionForSetting(temp_Settings_CUR)][temp_Settings_CUR] = temp_SettingsParamEntry;
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
						, std::string("Set the setting value using command-line arguments: ")
						+ std::string(to_string(temp_Settings_CUR))
						+ std::string(" ")
						+ temp_SettingsParamEntry.m_rawText
					);
				}
				else
				{
					std::string s_err = "PacketSnifferSettings::SetValue(): incorrect value => ";
					s_err += to_string(temp_Settings_CUR);
					s_err += "=";
					s_err += argv[i_next];
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, s_err);
					throw std::runtime_error(s_err.c_str());
				}

				i = i_next;
			}
			else
			{
				std::string s_err = "PacketSnifferSettings::SetValue(): incorrect value => ";
				s_err += to_string(temp_Settings_CUR);
				s_err += "=\"no value for parameter\"";
				logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, s_err);
				throw std::runtime_error(s_err.c_str());
			}
		}
	}
}

// Get setting value (SettingsParamEntry)
const packet_sniffer_settings::SettingsParamEntry& packet_sniffer_settings::PacketSnifferSettings::GetValue(Settings par_Settings)
{
	return m_settings[PacketSnifferSettings::GetSectionForSetting(par_Settings)][par_Settings];
}

// Get Settings by name
// Note: returns an integer representation of the Settings enumeration
// Note: returns -1 if setting name not exists
int packet_sniffer_settings::PacketSnifferSettings::GetSettingsByName(const char* par_SettingsName)
{
	if (par_SettingsName)
	{
		auto it = m_settingsName.find(par_SettingsName);
		if (it != m_settingsName.end())
		{
			return static_cast<int>(it->second);
		}
		else
		{
			return -1;
		}
	}
	else
	{
		return - 1;
	}
}

// Checks value for Settings
// Returns:
// true - if par_value is valid for par_Settings (par_out_SettingsParamEntry will contain the converted value)
// false - not
bool packet_sniffer_settings::PacketSnifferSettings::CheckValue(Settings par_Settings, const char* par_value, SettingsParamEntry& par_out_SettingsParamEntry)
{
	bool temp_bRetVal = false;

	if (par_value)
	{
		auto temp_SettingsDataType = GetSettingsDataType(par_Settings);
		switch (temp_SettingsDataType)
		{
		case packet_sniffer_settings::SettingsDataType::STRING_DATA_TYPE:
		{
			std::string temp_s("");
			temp_bRetVal = ConvertToString(par_value, temp_s);
			if (temp_bRetVal)
			{
				par_out_SettingsParamEntry.m_rawText = std::string(par_value);
				par_out_SettingsParamEntry.m_value = temp_s;
			}
		}
		break;
		case packet_sniffer_settings::SettingsDataType::BOOL_DATA_TYPE:
		{
			bool temp_b = false;
			temp_bRetVal = ConvertToBool(par_value, temp_b);
			if (temp_bRetVal)
			{
				par_out_SettingsParamEntry.m_rawText = std::string(par_value);
				par_out_SettingsParamEntry.m_value = temp_b;
			}
		}
		break;
		case packet_sniffer_settings::SettingsDataType::INT_DATA_TYPE:
		{
			int temp_i = 0;
			temp_bRetVal = ConvertToInt(par_value, temp_i);
			if (temp_bRetVal)
			{
				if (par_Settings == packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_SNAPLEN)
				{
					if (temp_i <= 0)
					{
						temp_bRetVal = false;
					}
				}
				else if (par_Settings == packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_PROMISC)
				{
					if (temp_i < 0 || temp_i > 1)
					{
						temp_bRetVal = false;
					}
				}
				else if (par_Settings == packet_sniffer_settings::Settings::PCAP_OPEN_LIVE_TO_MS)
				{
					if (temp_i < -1)
					{
						temp_bRetVal = false;
					}
				}
				else if (par_Settings == packet_sniffer_settings::Settings::PCAP_LOOP_PACKET_COUNT)
				{
					if (temp_i < -1 || temp_i == 0)
					{
						temp_bRetVal = false;
					}
				}
				else if (par_Settings == packet_sniffer_settings::Settings::DEMO_FILE_DEFAULT_SLEEP)
				{
					if (temp_i < 0)
					{
						temp_bRetVal = false;
					}
				}
				else if (par_Settings == packet_sniffer_settings::Settings::DEMO_FILE_REPROCESSINGS_COUNT)
				{
					if (temp_i < -1 || temp_i == 0)
					{
						temp_bRetVal = false;
					}
				}

				if (temp_bRetVal)
				{
					par_out_SettingsParamEntry.m_rawText = std::string(par_value);
					par_out_SettingsParamEntry.m_value = temp_i;
				}
			}
		}
		break;
		case packet_sniffer_settings::SettingsDataType::UNSIGNED_INT_DATA_TYPE:
		{
			unsigned int temp_ui = 0;
			temp_bRetVal = ConvertToUInt(par_value, temp_ui);
			if (par_Settings == packet_sniffer_settings::Settings::OTHER_IP_MAX_PACKET_BYTES || par_Settings == packet_sniffer_settings::Settings::OTHER_TCP_MAX_STREAM_BYTES)
			{
				if (temp_ui == 0)
				{
					temp_bRetVal = false;
				}
			}

			if (temp_bRetVal)
			{
				par_out_SettingsParamEntry.m_rawText = std::string(par_value);
				par_out_SettingsParamEntry.m_value = temp_ui;
			}
		}
		break;
		case packet_sniffer_settings::SettingsDataType::UNSIGNED_LONG_LONG_DATA_TYPE:
		{
			unsigned long long temp_ull = 0;
			temp_bRetVal = ConvertToUll(par_value, temp_ull);
			if (temp_bRetVal)
			{
				par_out_SettingsParamEntry.m_rawText = std::string(par_value);
				par_out_SettingsParamEntry.m_value = temp_ull;
			}
		}
		break;
		default:
			throw std::runtime_error("PacketSnifferSettings::CheckValue(): default");
			break;
		}
	}

	return temp_bRetVal;
}

// Converts the data type
// Returns:
// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
// false - not
bool packet_sniffer_settings::PacketSnifferSettings::ConvertToString(const char* par_in_value, std::string& par_out_value)
{
	if (par_in_value)
	{
		par_out_value = par_in_value;
		return true;
	}
	else
	{
		return false;
	}
}

// Converts the data type
// Returns:
// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
// false - not
bool packet_sniffer_settings::PacketSnifferSettings::ConvertToBool(const char* par_in_value, bool& par_out_value)
{
	if (par_in_value)
	{
		std::string s = par_in_value;

		if (s.empty())
		{
			return false;
		}

		auto loc = std::locale::locale();
		const auto& facet = std::use_facet<std::ctype<char>>(loc);
		facet.tolower(s.data(), s.data() + s.size());

		if (s == "true" || s == "1" || s == "yes")
		{
			par_out_value = true;
			return true;
		}
		else if (s == "false" || s == "0" || s == "no")
		{
			par_out_value = false;
			return true;
		}
		else
		{
			return false;
		}
	}
	else
	{
		return false;
	}
}

// Converts the data type
// Returns:
// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
// false - not
bool packet_sniffer_settings::PacketSnifferSettings::ConvertToInt(const char* par_in_value, int& par_out_value)
{
	if (par_in_value)
	{
		std::string s = par_in_value;

		if (s.empty())
		{
			return false;
		}

		try
		{
			par_out_value = std::stoi(s);
			return true;
		}
		catch (const std::exception&)
		{
			return false;
		}
	}
	else
	{
		return false;
	}
}

// Converts the data type
// Returns:
// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
// false - not
bool packet_sniffer_settings::PacketSnifferSettings::ConvertToUInt(const char* par_in_value, unsigned int& par_out_value)
{
	if (par_in_value)
	{
		std::string s = par_in_value;

		if (s.empty() || s[0] == '-')
		{
			return false;
		}

		try
		{
			unsigned long ul_value = std::stoul(s);
			if (ul_value > (std::numeric_limits<unsigned int>::max)())
			{
				throw std::out_of_range("Value out of range for unsigned int");
			}
			par_out_value = static_cast<unsigned int>(ul_value);

			return true;
		}
		catch (const std::exception&)
		{
			return false;
		}
	}
	else
	{
		return false;
	}
}

// Converts the data type
// Returns:
// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
// false - not
bool packet_sniffer_settings::PacketSnifferSettings::ConvertToUll(const char* par_in_value, unsigned long long& par_out_value)
{
	if (par_in_value)
	{
		std::string s = par_in_value;

		if (s.empty() || s[0] == '-')
		{
			return false;
		}

		try
		{
			par_out_value = std::stoull(s);
			return true;
		}
		catch (const std::exception&)
		{
			return false;
		}
	}
	else
	{
		return false;
	}
}

// Save packet sniffer settings to file
void packet_sniffer_settings::PacketSnifferSettings::SaveToFile(const utf8path::Utf8Path& par_Utf8Path)
{
	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	std::ofstream file_to_save(par_Utf8Path.ToPath());
	if (!file_to_save.is_open())
	{
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error
			, std::string("Cannot open settings file for writing: ")
			+ par_Utf8Path.GetString()
			+ std::string("\n")
		);
	}
	else
	{
		size_t temp_iSectionNum_CUR = 0;
		size_t temp_iSectionNum_MAX = m_settings.size();
		for (const auto& sectionPair : m_settings)
		{
			auto temp_SettingsSections = sectionPair.first;
			const auto& settingsMap = sectionPair.second;

			file_to_save << to_string(temp_SettingsSections) << "\n";

			for (const auto& settingPair : settingsMap)
			{
				auto temp_Settings = settingPair.first;
				const auto& temp_Settings_value = settingPair.second;

				file_to_save << "\n" << GetNoteForSetting(temp_Settings) << "\n";
				file_to_save << to_string(temp_Settings) << "=" << temp_Settings_value.m_rawText << "\n";
			}

			++temp_iSectionNum_CUR;
			if (temp_iSectionNum_CUR < temp_iSectionNum_MAX)
			{
				file_to_save << "\n";
			}
		}

		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
			, std::string("Default settings file created: ")
			+ par_Utf8Path.GetString()
			+ std::string("\n")
		);
	}
}

// Load packet sniffer settings from file
void packet_sniffer_settings::PacketSnifferSettings::LoadFromFile(const utf8path::Utf8Path& par_Utf8Path)
{
	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	if (!par_Utf8Path.IsExists())
	{
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error
			, std::string("Settings file not found\n")
			+ std::string("Trying to create a default settings file\n")
		);

		packet_sniffer_settings::PacketSnifferSettings temp_PacketSnifferSettings_default;
		temp_PacketSnifferSettings_default.SaveToFile(par_Utf8Path);
	}

	std::ifstream file_to_read(par_Utf8Path.ToPath());
	if (!file_to_read.is_open())
	{
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error
			, std::string("Cannot open settings file for reading: ")
			+ par_Utf8Path.GetString()
			+ std::string("\n")
		);
	}
	else
	{
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
			, std::string("Reading the settings file: ")
			+ par_Utf8Path.GetString()
		);

		bool temp_IsSettingsExists = false;
		std::string line;
		while (std::getline(file_to_read, line))
		{
			auto first_non_whitespace = line.find_first_not_of(" \t\r\n");
			if (first_non_whitespace != std::string::npos)
			{
				line.erase(0, first_non_whitespace);
			}
			auto last_non_whitespace = line.find_last_not_of(" \t\r\n");
			if (last_non_whitespace != std::string::npos)
			{
				line.erase(last_non_whitespace + 1);
			}

			if (line.empty() || line[0] == '#')
			{
				continue;
			}
			if (line.front() == '[' && line.back() == ']')
			{
				continue;
			}

			// key=value
			auto pos = line.find('=');
			if (pos == std::string::npos)
			{
				continue;
			}

			std::string key = line.substr(0, pos);
			std::string value = line.substr(pos + 1);

			int temp_iSettings = GetSettingsByName(key.c_str());
			if (temp_iSettings >= 0 && temp_iSettings < packet_sniffer_settings::g_Settings_COUNT)
			{
				SetValue(static_cast<Settings>(temp_iSettings), value.c_str());
				temp_IsSettingsExists = true;
			}
		}

		if (temp_IsSettingsExists)
		{
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
				, std::string("The settings file has been read: ")
				+ par_Utf8Path.GetString()
				+ std::string("\n")
			);
		}
		else
		{
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::General
				, std::string("The settings file does not contain any useful data: ")
				+ par_Utf8Path.GetString()
				+ std::string("\n")
			);
		}
	}
}

// Update logger settings
void packet_sniffer_settings::PacketSnifferSettings::UpdateLoggerSettings()
{
	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	auto logMaxFileSize = std::get<unsigned long long>(GetValue(packet_sniffer_settings::Settings::LOG_MAX_FILE_SIZE).m_value);
	logger.SetMaxFileSize(logMaxFileSize);

	auto levelFlags_Info = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info);
	levelFlags_Info.m_bIsNeedOutToDisplay = std::get<bool>(GetValue(packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_DISPLAY).m_value);
	levelFlags_Info.m_bIsNeedOutToFile = std::get<bool>(GetValue(packet_sniffer_settings::Settings::LOG_INFO_IS_NEED_OUT_TO_FILE).m_value);
	logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info, levelFlags_Info);
}
