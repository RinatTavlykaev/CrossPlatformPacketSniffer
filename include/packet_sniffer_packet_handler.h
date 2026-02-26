#pragma once
#ifndef PACKET_SNIFFER_PACKET_HANDLER_H
#define PACKET_SNIFFER_PACKET_HANDLER_H

#include <cctype>
#include <ctime>
#include <iomanip>
#include <regex>

#include <zlib.h>
#include <brotli/decode.h>

#include "packet_sniffer_headers_handler.h"
#include "packet_sniffer_ip_reassembly.h"
#include "packet_sniffer_tcp_reassembly.h"

#include "packet_sniffer_logger.h"

namespace packet_sniffer
{
	class PacketSniffer;
}

namespace packet_sniffer_packet_handler
{
	// Payload output config
	struct PayloadOutputConfig
	{
		// Preview size (for IP payload; number of first characters)
		// Note: If the value is 0, no preview is required
		size_t ipPreviewLen{ 64 };

		// Preview size (for TCP payload; number of first characters)
		// Note: If the value is 0, no preview is required
		size_t tcpPreviewLen{ 64 };

		// Flag: true - save HTTP Request/Response; false - no
		bool saveHttp{ true };
	};

	enum class DecodeChunkedStatus : int
	{
		Ok = 0,
		Error
	};

	struct DecodeChunkedResult
	{
		std::vector<uint8_t> data;
		DecodeChunkedStatus status{ DecodeChunkedStatus::Error };
		std::string message;
	};

	// Decode chunked
	DecodeChunkedResult DecodeChunked(const std::vector<uint8_t>& in);

	enum class DecompressStatus : int
	{
		Ok = 0,
		Partial,
		Error
	};

	struct DecompressResult
	{
		std::vector<uint8_t> data;
		bool complete{ false }; // true = stream is complete (full); false = truncated or error
		DecompressStatus status{ DecompressStatus::Error };
		std::string message;
	};

	// Decompress gzip
	DecompressResult DecompressGzip(const uint8_t* src, size_t len);
	// Decompress deflate
	DecompressResult DecompressDeflate(const uint8_t* src, size_t len);
	// Decompress brotli
	DecompressResult DecompressBrotli(const uint8_t* src, size_t len);

	// Streamed inflate for zlib/deflate/gzip
	// windowBits:
	// 15+16 -> gzip
	// 15    -> zlib-wrapped deflate
	// -15   -> raw deflate
	DecompressResult ZlibInflateStream(const uint8_t* src, size_t len, int windowBits);

	// Growable output buffer write
	inline void AppendChunk(std::vector<uint8_t>& out, const uint8_t* buf, size_t n)
	{
		if (n)
		{
			size_t base = out.size();
			out.resize(base + n);
			std::memcpy(out.data() + base, buf, n);
		}
	}

	// Sanitize filename
	inline std::string SanitizeFileName(const std::string& s)
	{
		return std::regex_replace(s, std::regex("[^A-Za-z0-9._-]"), ".");
	}

	// Remove spaces from the left (leading) of a string
	inline void lTrim(std::string& s)
	{
		// Find the first character that is not a whitespace
		auto it = std::find_if(s.begin(), s.end(), [](unsigned char ch) {
			return !std::isspace(ch);
		});

		// Erase the characters from the beginning up to the first non-space character
		s.erase(s.begin(), it);
	}

	// Remove spaces from the right (trailing) of a string
	inline void rTrim(std::string& s)
	{
		// Find the first character from the end that is NOT a whitespace character
		// The base() of the reverse iterator points to the element *after* the one
		// the reverse iterator currently points to (which is the new logical end)
		s.erase(std::find_if(s.rbegin(), s.rend(), [](unsigned char c) {
			return !std::isspace(c);
		}).base(), s.end());
	}

	// Format timestamp as YYYY-mm-dd_HH-MM-SS.mmmmmm (24-hour format)
	inline std::string FormatTimeStamp(const packet_sniffer_headers_handler::PacketMeta& meta)
	{
		std::time_t t = meta.ts.tv_sec;
		std::tm tm{};

#if defined(_WIN32)
		// Windows secure version
		localtime_s(&tm, &t);
#else
		// POSIX secure version
		localtime_r(&t, &tm);
#endif

		std::ostringstream oss;
		oss << std::put_time(&tm, "%Y-%m-%d_%H-%M-%S");
		oss << "." << std::setw(6) << std::setfill('0') << meta.ts.tv_usec;
		return oss.str();
	}

	// Packet sniffer packet handler
	class PacketSnifferPacketHandler
	{
		friend class packet_sniffer::PacketSniffer;

	public:
		// Packet handler
		void PacketHandler(u_char* par_info, const pcap_pkthdr* par_header, const u_char* par_packet);

		void Clear()
		{
			m_PacketMeta = packet_sniffer_headers_handler::PacketMeta();
			m_ParsedHeaders = packet_sniffer_headers_handler::ParsedHeaders();
			m_ParsedL3L4 = packet_sniffer_headers_handler::ParsedL3L4();
			m_ParsedL7 = packet_sniffer_headers_handler::ParsedL7();

			m_info = std::string("");

			m_oss.str("");
			m_oss.clear();

			m_httpBuffers.clear();

			m_ipReassembly.Clear();
			m_tcpReassembly.Clear();
		}

	private:
		void Processing(const packet_sniffer_headers_handler::PacketMeta& meta
			, const packet_sniffer_headers_handler::ParsedHeaders& ph
			, const packet_sniffer_headers_handler::ParsedL3L4& l3l4
			, const packet_sniffer_headers_handler::ParsedL7& l7
			, const std::string& info
			, const u_char* pkt
		);

		// Save the full HTTP message
		void SaveHttpMessage(const packet_sniffer_tcp_reassembly::TcpStreamKey& key
			, bool dir
			, const std::vector<uint8_t>& buf
			, bool chunked
			, bool isResponse
			, const std::string& payload
			, const size_t headerEnd
			, const std::string& headersLower
		);

		// Helper for TcpReassembly event: onDataAvailable()
		void TcpReassembly_OnDataAvailable(const packet_sniffer_tcp_reassembly::TcpStreamKey& key, bool dir, const uint8_t* data, size_t len);

	private:
		packet_sniffer_headers_handler::PacketMeta m_PacketMeta;
		packet_sniffer_headers_handler::ParsedHeaders m_ParsedHeaders;
		packet_sniffer_headers_handler::ParsedL3L4 m_ParsedL3L4;
		packet_sniffer_headers_handler::ParsedL7 m_ParsedL7;
		std::string m_info;
		std::ostringstream m_oss;

		PayloadOutputConfig m_PayloadOutputConfig;

		// HTTP buffers for each TCP stream
		// Key: TcpStreamKey + direction (true=C->S, false=S->C)
		std::map<std::pair<packet_sniffer_tcp_reassembly::TcpStreamKey, bool>, std::vector<uint8_t>> m_httpBuffers;

		// Checking the completion of a chunked response
		bool IsChunkedComplete(const std::string& payload);

		// IP reassembly (IPv4 + IPv6)
		packet_sniffer_ip_reassembly::IpReassembly m_ipReassembly{/*default config*/};
		// TCP reassembly (IPv4 + IPv6)
		packet_sniffer_tcp_reassembly::TcpReassembly m_tcpReassembly
		{
			{/*default config*/},
			{
				// onStreamOpen
				[this](const packet_sniffer_tcp_reassembly::TcpStreamKey& key) {
					m_oss << "  [TCP stream opened: "
						  << (key.isIPv6 ? "IPv6" : "IPv4")
						  << " srcPort=" << key.srcPort
						  << " dstPort=" << key.dstPort << "]\n";
				},
				// onStreamClose
				[this](const packet_sniffer_tcp_reassembly::TcpStreamKey& key) {
					m_oss << "  [TCP stream closed: "
						  << (key.isIPv6 ? "IPv6" : "IPv4")
						  << " srcPort=" << key.srcPort
						  << " dstPort=" << key.dstPort << "]\n";
				},
				// onDataAvailable
				[this](const packet_sniffer_tcp_reassembly::TcpStreamKey& key, bool dir, const uint8_t* data, size_t len) {
					TcpReassembly_OnDataAvailable(key, dir, data, len);
				}
			}
		};
	};
}

#endif // !PACKET_SNIFFER_PACKET_HANDLER_H
