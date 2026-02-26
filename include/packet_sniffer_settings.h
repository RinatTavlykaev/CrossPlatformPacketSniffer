#pragma once
#ifndef PACKET_SNIFFER_SETTINGS_H
#define PACKET_SNIFFER_SETTINGS_H

#include <iostream>
#include <filesystem>
#include <string>
#include <map>
#include <algorithm>
#include <variant>
#include <type_traits>

#include "app_paths.h"

namespace packet_sniffer_settings
{
	// Converts "par_value" to "std::string"
	template <typename T>
	std::string to_string(const T& par_value)
	{
		std::ostringstream oss;

		if constexpr (std::is_same_v<std::decay_t<T>, bool>)
		{
			oss << std::boolalpha << par_value;
		}
		else
		{
			oss << par_value;
		}

		if constexpr (std::is_floating_point_v<std::decay_t<T>>)
		{
			std::string s = oss.str();
			if (auto pos = s.find(','); pos != std::string::npos)
			{
				s[pos] = '.';
			}
			return s;
		}
		else
		{
			return oss.str();
		}
	}

	// Settings sections
	enum class SettingsSections : int
	{
		PACKET_FILTER = 0,
		DEMO,
		LOG,
		OTHER
	};
	// count settings sections
	const int g_SettingsSections_COUNT = 4;
	const char* to_string(SettingsSections par_SettingsSections);

	// Settings
	enum class Settings : int
	{
		/* ===PACKET_FILTER section=== */

		// Device/interface name
		// data type -> std::string
		DEVICE_NAME = 0,

		// Pcap-filter (Berkeley Packet Filter)
		// data type -> std::string
		// for example: "tcp port 80", "port 443", "udp" etc.
		FILTER_EXTENSION,

		// The maximum length (in bytes) of each captured packet. If the packet is longer, it will be truncated.
		// data type -> int
		PCAP_OPEN_LIVE_SNAPLEN,

		// Capture mode:
		// 1 - enable promiscuous mode(the card accepts all packets, not just those addressed to it).
		// 0 - normal mode(only packets addressed to the interface).
		// data type -> int
		PCAP_OPEN_LIVE_PROMISC,

		// Packet buffering timeout in milliseconds.
		// Determines how long the library will wait before returning collected packets.
		// If 0, the return will occur immediately(without delay).
		// If -1, the timeout is disabled(waiting until the buffer is full).
		// data type -> int
		PCAP_OPEN_LIVE_TO_MS,

		// Number of packets to process
		// A value of -1 is equivalent to infinity
		// data type -> int
		PCAP_LOOP_PACKET_COUNT,

		/* ===DEMO section=== */

		// Flag: true - use packet time (read from demo files); false - no
		// data type -> bool
		DEMO_FILE_IS_USE_TIME_VAL,

		// Number of milliseconds after which the next packet will be read from the file.
		// Note: Used if DEMO_FILE_IS_USE_TIME_VAL = false
		// data type -> int
		DEMO_FILE_DEFAULT_SLEEP,

		// Number of reprocessings of demo files
		// A value of -1 is equivalent to infinity
		// data type -> int
		DEMO_FILE_REPROCESSINGS_COUNT,

		/* ===LOG section=== */

		// Flag: true - outputting packet information to the screen; false - no
		// data type -> bool
		LOG_INFO_IS_NEED_OUT_TO_DISPLAY,

		// Flag: true - outputting packet information to a file; false - no
		// data type -> bool
		LOG_INFO_IS_NEED_OUT_TO_FILE,

		// Log file size limit (in bytes)
		// For example: 10 megabytes = 10*1024*1024 = 10485760 bytes
		// Note: If the specified value is exceeded, a new log file will be created
		// data type -> unsigned long long
		LOG_MAX_FILE_SIZE,

		/* ===OTHER section=== */

		// Maximum allowed reassembled packet size (for IP reassembly; in bytes)
		// For example: 2 megabytes = 2*1024*1024 = 2097152 bytes
		// data type -> unsigned int
		OTHER_IP_MAX_PACKET_BYTES,

		// Preview size (for IP payload; number of first characters)
		// For example: 64 = first 64 characters
		// Note: If the value is 0, no preview is required
		// data type -> unsigned int
		OTHER_IP_PREVIEW_LEN,

		// Maximum contiguous buffer per direction (for TCP reassembly; in bytes)
		// For example: 8 megabytes = 8*1024*1024 = 8388608 bytes
		// data type -> unsigned int
		OTHER_TCP_MAX_STREAM_BYTES,

		// Preview size (for TCP payload; number of first characters)
		// For example: 64 = first 64 characters
		// Note: If the value is 0, no preview is required
		// data type -> unsigned int
		OTHER_TCP_PREVIEW_LEN,

		// Flag: true - save HTTP Request/Response; false - no
		// data type -> bool
		OTHER_SAVE_HTTP
	};
	// count settings
	const int g_Settings_COUNT = 17;
	const char* to_string(Settings par_Settings);

	// Settings data type
	enum class SettingsDataType : int
	{
		STRING_DATA_TYPE = 0,
		BOOL_DATA_TYPE,
		INT_DATA_TYPE,
		UNSIGNED_INT_DATA_TYPE,
		UNSIGNED_LONG_LONG_DATA_TYPE
	};
	// corresponds to the data types of the SettingsDataType enumeration
	using SettingsParamValue = std::variant<std::string, bool, int, unsigned int, unsigned long long>;
	struct SettingsParamEntry
	{
		SettingsParamEntry() : m_rawText(std::string("")), m_value(SettingsParamValue()) {}
		SettingsParamEntry(std::string par_rawText, SettingsParamValue par_value)
			: m_rawText(par_rawText)
			, m_value(par_value)
		{}

		// string representation of "m_value"
		std::string m_rawText;
		// actual value
		SettingsParamValue m_value;
	};

	// Packet sniffer settings
	class PacketSnifferSettings
	{
	public:
		// Default constructor
		PacketSnifferSettings();

		// Set default value for setting
		void SetDefault();

		// Set setting value
		void SetValue(Settings par_Settings, const char* par_value);

		// Set setting value
		// Note: parsing command-line arguments
		void SetValue(int argc, char* argv[]);

		// Set setting value
		template <typename T>
		void SetValue(Settings par_Settings, const T& par_value)
		{
			std::string s = to_string(par_value);
			SetValue(par_Settings, s.c_str());
		}

		// Get setting value (SettingsParamEntry)
		const SettingsParamEntry& GetValue(Settings par_Settings);

		// Get Settings by name
		// Note: returns an integer representation of the Settings enumeration
		// Note: returns -1 if setting name not exists
		int GetSettingsByName(const char* par_SettingsName);

		// Checks value for Settings
		// Returns:
		// true - if par_value is valid for par_Settings (par_out_SettingsParamEntry will contain the converted value)
		// false - not
		bool CheckValue(Settings par_Settings, const char* par_value, SettingsParamEntry& par_out_SettingsParamEntry);

		// Converts the data type
		// Returns:
		// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
		// false - not
		bool ConvertToString(const char* par_in_value, std::string& par_out_value);

		// Converts the data type
		// Returns:
		// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
		// false - not
		bool ConvertToBool(const char* par_in_value, bool& par_out_value);

		// Converts the data type
		// Returns:
		// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
		// false - not
		bool ConvertToInt(const char* par_in_value, int& par_out_value);

		// Converts the data type
		// Returns:
		// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
		// false - not
		bool ConvertToUInt(const char* par_in_value, unsigned int& par_out_value);

		// Converts the data type
		// Returns:
		// true - if par_in_value is valid for par_out_value (par_out_value will contain the converted value)
		// false - not
		bool ConvertToUll(const char* par_in_value, unsigned long long& par_out_value);

		// Save packet sniffer settings to file
		void SaveToFile(const utf8path::Utf8Path& par_Utf8Path);

		// Load packet sniffer settings from file
		void LoadFromFile(const utf8path::Utf8Path& par_Utf8Path);

		// Update logger settings
		void UpdateLoggerSettings();

	private:
		// Get section for setting
		SettingsSections GetSectionForSetting(Settings par_Settings);

		// Get note for setting
		const char* GetNoteForSetting(Settings par_Settings);

		// Get default value for setting
		SettingsParamEntry GetDefaultValueForSetting(Settings par_Settings);

		// Get Settings data type
		SettingsDataType GetSettingsDataType(Settings par_Settings);

	private:
		// packet sniffer settings
		std::map<SettingsSections, std::map<Settings, SettingsParamEntry>> m_settings;

		// text name of settings
		std::map<std::string, Settings> m_settingsName;
	};
}

#endif // !PACKET_SNIFFER_SETTINGS_H
