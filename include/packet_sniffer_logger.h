#pragma once
#ifndef PACKET_SNIFFER_LOGGER_H
#define PACKET_SNIFFER_LOGGER_H

#include <iostream>
#include <fstream>
#include <string>
#include <map>
#include <vector>
#include <memory>
#include <ctime>
#include <chrono>
#include <iomanip>
#include <mutex>
#include <sstream>

#include "app_paths.h"

namespace packet_sniffer_packet_handler
{
	class PacketSnifferPacketHandler;
}

namespace packet_sniffer_logger
{
	// Packet sniffer logger
	class PacketSnifferLogger
	{
		friend class packet_sniffer_packet_handler::PacketSnifferPacketHandler;

	public:
		// Logging levels
		enum Level : int
		{
			General = 0, // General information
			Error,       // Error information
			Info         // Packet information
		};
		// count PacketSnifferLogger::Level
		const int Level_COUNT = 3;
		const char* to_string(Level par_Level)
		{
			switch (par_Level)
			{
			case packet_sniffer_logger::PacketSnifferLogger::General:
				return "General";
			case packet_sniffer_logger::PacketSnifferLogger::Error:
				return "Error";
			case packet_sniffer_logger::PacketSnifferLogger::Info:
				return "Info";
			default:
				throw std::runtime_error("PacketSnifferLogger::Level: UNKNOWN");
			}
		}

		// flags for PacketSnifferLogger::Level
		struct LevelFlags
		{
			bool m_bIsNeedOutToDisplay{ true };
			bool m_bIsNeedOutToFile{ true };
		};

		// helper structure for generating log file names
		struct FileNameHelper
		{
			// root directory of current session logs
			utf8path::Utf8Path m_rootCacheDir;
			// file name prefix
			std::string m_fileNamePrefix;
		};

		// Access to a single copy
		static PacketSnifferLogger& Instance()
		{
			static PacketSnifferLogger logger;
			return logger;
		}

		// Initialization
		// Note: par_cacheDir - path to the log folder
		static PacketSnifferLogger& Init(utf8path::Utf8Path& par_cacheDir)
		{
			auto& logger = Instance();
			std::lock_guard<std::mutex> lock(logger.m_mutex);

			logger.CloseFileAll(false);

			logger.m_fileNameHelper.m_fileNamePrefix = logger.GetCurrentDateTime(true);
			logger.m_fileNameHelper.m_rootCacheDir = par_cacheDir / logger.m_fileNameHelper.m_fileNamePrefix;

			bool temp_bIsNeedFileLog = false;

			for (int i = 0; i < logger.Level_COUNT; ++i)
			{
				if (logger.m_LevelFlags[static_cast<Level>(i)].m_bIsNeedOutToFile)
				{
					temp_bIsNeedFileLog = true;
					break;
				}
			}

			if (temp_bIsNeedFileLog)
			{
				if (!logger.m_fileNameHelper.m_rootCacheDir.IsExists())
				{
					auto ec = logger.m_fileNameHelper.m_rootCacheDir.CreateDirectories();
					if (ec)
					{
						throw std::runtime_error("PacketSnifferLogger::Init(): CreateDirectories() failed: " + ec.message());
					}
				}

				for (int i = 0; i < logger.Level_COUNT; ++i)
				{
					auto lv = static_cast<Level>(i);
					if (logger.m_LevelFlags[lv].m_bIsNeedOutToFile)
					{
						auto levelDir = logger.m_fileNameHelper.m_rootCacheDir / logger.to_string(lv);
						if (!levelDir.IsExists())
						{
							auto levelDir_ec = levelDir.CreateDirectories();
							if (levelDir_ec)
							{
								throw std::runtime_error("PacketSnifferLogger::Init(): CreateDirectories() failed: " + levelDir_ec.message());
							}
						}
						logger.OpenFile(lv);
					}
				}
			}

			logger.m_isInitialized = true;
			return logger;
		}

		// Destructor: flush everything and close files
		~PacketSnifferLogger()
		{
			FlushAll();
			for (auto& kv : m_fileStreams)
			{
				if (kv.second && kv.second->is_open())
				{
					kv.second->close();
				}
			}
		}

		// Set current logging level via "operator<<" (thread-safe)
		PacketSnifferLogger& operator<<(Level par_Level)
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			m_currentLevel = par_Level;
			return *this;
		}

		// Generic output for any type (thread-safe)
		template<typename T>
		PacketSnifferLogger& operator<<(const T& par_value)
		{
			std::lock_guard<std::mutex> lock(m_mutex);

			if (!m_isInitialized)
			{
				throw std::runtime_error("PacketSnifferLogger class is not initialized");
			}

			if (m_LevelFlags[m_currentLevel].m_bIsNeedOutToDisplay)
			{
				GetConsoleStream(m_currentLevel) << par_value;
			}
			if (m_LevelFlags[m_currentLevel].m_bIsNeedOutToFile)
			{
				(*m_fileStreams[m_currentLevel]) << par_value;
				CheckRotation(m_currentLevel);
			}
			return *this;
		}

		// Support standard manipulators like std::endl, std::hex, std::dec, std::fixed, etc. (thread-safe)
		PacketSnifferLogger& operator<<(std::ostream& (*par_manip)(std::ostream&))
		{
			std::lock_guard<std::mutex> lock(m_mutex);

			if (!m_isInitialized)
			{
				throw std::runtime_error("PacketSnifferLogger class is not initialized");
			}

			if (m_LevelFlags[m_currentLevel].m_bIsNeedOutToDisplay)
			{
				par_manip(GetConsoleStream(m_currentLevel));
			}
			if (m_LevelFlags[m_currentLevel].m_bIsNeedOutToFile)
			{
				par_manip(*m_fileStreams[m_currentLevel]);
				CheckRotation(m_currentLevel);
			}
			return *this;
		}

		// Support <iomanip> manipulators like std::setw, std::setfill, std::setprecision, etc. (thread-safe)
		template<typename Manip>
		PacketSnifferLogger& operator<<(Manip par_manip)
		{
			std::lock_guard<std::mutex> lock(m_mutex);

			if (!m_isInitialized)
			{
				throw std::runtime_error("PacketSnifferLogger class is not initialized");
			}

			if (m_LevelFlags[m_currentLevel].m_bIsNeedOutToDisplay)
			{
				GetConsoleStream(m_currentLevel) << par_manip;
			}
			if (m_LevelFlags[m_currentLevel].m_bIsNeedOutToFile)
			{
				(*m_fileStreams[m_currentLevel]) << par_manip;
				CheckRotation(m_currentLevel);
			}
			return *this;
		}

		// Explicit flush for current level (console and file) - thread-safe
		void Flush()
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			GetConsoleStream(m_currentLevel).flush();
			m_fileStreams[m_currentLevel]->flush();
		}

		// Flush all levels (console and files) - thread-safe
		void FlushAll()
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			std::cout.flush();
			std::cerr.flush();
			for (auto& kv : m_fileStreams)
			{
				if (kv.second && kv.second->is_open())
				{
					kv.second->flush();
				}
			}
		}

		// Atomic write of a full line under one lock
		void WriteLine(Level par_Level, const std::string& par_message, bool par_isNeedEndLine = true)
		{
			std::lock_guard<std::mutex> lock(m_mutex);

			if (!m_isInitialized)
			{
				throw std::runtime_error("PacketSnifferLogger class is not initialized");
			}

			if (m_LevelFlags[par_Level].m_bIsNeedOutToDisplay)
			{
				if (par_isNeedEndLine)
				{
					GetConsoleStream(par_Level) << par_message << std::endl;
				}
				else
				{
					GetConsoleStream(par_Level) << par_message;
				}
			}
			if (m_LevelFlags[par_Level].m_bIsNeedOutToFile)
			{
				if (par_isNeedEndLine)
				{
					(*m_fileStreams[par_Level]) << par_message << std::endl;
				}
				else
				{
					(*m_fileStreams[par_Level]) << par_message;
				}
				CheckRotation(par_Level);
			}
		}

		// RAII guard to save/restore stream flags automatically
		class FlagsGuard
		{
		public:
			explicit FlagsGuard(PacketSnifferLogger& par_logger) : m_logger(par_logger)
			{
				m_logger.SaveStreamFlags();
			}
			~FlagsGuard()
			{
				m_logger.RestoreStreamFlags();
			}
		private:
			PacketSnifferLogger& m_logger;
		};

		// Save flags for cout, cerr, and per-level files (thread-safe)
		void SaveStreamFlags()
		{
			std::lock_guard<std::mutex> lock(m_mutex);

			m_savedFlagsConsoleOut = std::cout.flags();
			m_savedFlagsConsoleErr = std::cerr.flags();
			m_savedFlagsFiles.clear();

			for (auto& kv : m_fileStreams)
			{
				if (kv.second && kv.second->is_open())
				{
					m_savedFlagsFiles[kv.first] = kv.second->flags();
				}
			}
		}

		// Restore previously saved flags (thread-safe)
		void RestoreStreamFlags()
		{
			std::lock_guard<std::mutex> lock(m_mutex);

			std::cout.flags(m_savedFlagsConsoleOut);
			std::cerr.flags(m_savedFlagsConsoleErr);

			for (auto& kv : m_fileStreams)
			{
				if (kv.second && kv.second->is_open())
				{
					auto it = m_savedFlagsFiles.find(kv.first);
					if (it != m_savedFlagsFiles.end())
					{
						kv.second->flags(it->second);
					}
				}
			}
		}

		// Current time with milliseconds in 24-hour format ("YYYY-mm-dd_HH-MM-SS-mmm")
		std::string GetCurrentDateTime(bool par_isNeedMilliseconds = true)
		{
			// Get current time point
			const auto now = std::chrono::system_clock::now();
			const auto in_time_t = std::chrono::system_clock::to_time_t(now);
			const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;

			// Thread-safe conversion to local time
			std::tm localTm{};
#if defined(_WIN32)
			// Windows secure version
			localtime_s(&localTm, &in_time_t);
#else
			// POSIX secure version
			localtime_r(&in_time_t, &localTm);
#endif

			std::ostringstream oss;
			oss << std::put_time(&localTm, "%Y-%m-%d_%H-%M-%S");
			if (par_isNeedMilliseconds)
			{
				// Append milliseconds (zero-padded to 3 digits)
				oss << "-" << std::setw(3) << std::setfill('0') << ms.count();
			}
			return oss.str();
		}

		// Get Level flags
		LevelFlags GetLevelFlags(Level par_Level)
		{
			return m_LevelFlags[par_Level];
		}
		// Set Level flags
		void SetLevelFlags(Level par_Level, LevelFlags& par_LevelFlags)
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			m_LevelFlags[par_Level] = par_LevelFlags;
			if (!par_LevelFlags.m_bIsNeedOutToFile && m_fileStreams[par_Level] && m_fileStreams[par_Level]->is_open())
			{
				m_fileStreams[par_Level]->flush();
				m_fileStreams[par_Level]->close();
			}
			else if (par_LevelFlags.m_bIsNeedOutToFile && m_fileStreams[par_Level] && !m_fileStreams[par_Level]->is_open() && m_isInitialized)
			{
				OpenFile(par_Level);
			}
		}

		// Get log file size limit (in bytes)
		std::uint64_t GetMaxFileSize()
		{
			return m_maxFileSize;
		}
		// Set log file size limit (in bytes)
		void SetMaxFileSize(std::uint64_t par_maxFileSize)
		{
			std::lock_guard<std::mutex> lock(m_mutex);
			m_maxFileSize = par_maxFileSize;
		}

		// Close all log files open for writing
		void CloseFileAll(bool par_isNeedLockMutex)
		{
			if (par_isNeedLockMutex)
			{
				std::lock_guard<std::mutex> lock(m_mutex);
			}
			std::cout.flush();
			std::cerr.flush();
			for (auto& kv : m_fileStreams)
			{
				if (kv.second && kv.second->is_open())
				{
					kv.second->flush();
					kv.second->close();
				}
			}
		}

		// Get flag: true - PacketSnifferLogger class is initialized; false - no
		bool GetIsInitialized()
		{
			return m_isInitialized;
		}

	private:
		// Constructor (private)
		// Note: use PacketSnifferLogger::Instance()
		PacketSnifferLogger()
			: m_isInitialized(false)
			, m_currentLevel(Level::General)
			, m_maxFileSize(10 * 1024 * 1024) // 10MB
		{
			m_LevelFlags.resize(static_cast<size_t>(Level_COUNT), LevelFlags());
			for (int i = 0; i < Level_COUNT; ++i)
			{
				m_LevelFlags[i].m_bIsNeedOutToDisplay = true;
				m_LevelFlags[i].m_bIsNeedOutToFile = true;
				m_fileIndex[static_cast<Level>(i)] = 0;
				m_fileStreams[static_cast<Level>(i)] = std::make_unique<std::ofstream>();
			}
		}
		// Note: use PacketSnifferLogger::Instance()
		PacketSnifferLogger(const PacketSnifferLogger&) = delete;
		// Note: use PacketSnifferLogger::Instance()
		PacketSnifferLogger& operator=(const PacketSnifferLogger&) = delete;

		std::ostream& GetConsoleStream(Level par_Level)
		{
			return (par_Level == Level::Error) ? std::cerr : std::cout;
		}

		void OpenFile(Level par_Level)
		{
			if (m_LevelFlags[par_Level].m_bIsNeedOutToFile)
			{
				auto idx = m_fileIndex[par_Level] + 1;
				std::string name = GetFileName(par_Level, idx);
				m_fileStreams[par_Level]->open(name, std::ios::app);
				if (!m_fileStreams[par_Level]->is_open())
				{
					throw std::runtime_error("Failed to open log file: " + name);
				}
				m_fileIndex[par_Level] = idx;
			}
		}

		void CheckRotation(Level par_Level)
		{
			if (m_LevelFlags[par_Level].m_bIsNeedOutToFile)
			{
				auto& stream = m_fileStreams[par_Level];
				if (!stream)
				{
					return;
				}

				if (stream->is_open())
				{
					stream->flush();
					stream->seekp(0, std::ios::end);
					
					auto pos = stream->tellp();
					if (pos == std::ostream::pos_type(-1))
					{
						stream->clear();
						stream->seekp(0, std::ios::end);
						pos = stream->tellp();
					}

					auto size = static_cast<std::uint64_t>(pos);
					if (size >= m_maxFileSize)
					{
						stream->close();
						OpenFile(par_Level);
					}
				}
				else
				{
					OpenFile(par_Level);
				}
			}
		}

		std::string GetFileName(Level par_Level, size_t par_index)
		{
			std::ostringstream oss;
			oss << m_fileNameHelper.m_fileNamePrefix << "_" << std::setw(6) << std::setfill('0') << par_index << ".txt";

			auto fileName = m_fileNameHelper.m_rootCacheDir / to_string(par_Level) / oss.str();

			return fileName.GetString();
		}

	private:
		std::mutex m_mutex;

		bool m_isInitialized;
		Level m_currentLevel;
		std::vector<LevelFlags> m_LevelFlags;

		// log file size limit (in bytes)
		std::uint64_t m_maxFileSize;

		std::map<Level, std::unique_ptr<std::ofstream>> m_fileStreams;
		std::map<Level, size_t> m_fileIndex;

		// saved flags storage
		std::ios_base::fmtflags m_savedFlagsConsoleOut{};
		std::ios_base::fmtflags m_savedFlagsConsoleErr{};
		std::map<Level, std::ios_base::fmtflags> m_savedFlagsFiles;

		// helper structure for generating log file names
		FileNameHelper m_fileNameHelper;
	};
}

#endif // !PACKET_SNIFFER_LOGGER_H
