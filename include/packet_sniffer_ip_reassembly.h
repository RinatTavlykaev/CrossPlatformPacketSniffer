#pragma once
#ifndef PACKET_SNIFFER_IP_REASSEMBLY_H
#define PACKET_SNIFFER_IP_REASSEMBLY_H

#include <unordered_map>
#include <map>
#include <vector>
#include <optional>
#include <chrono>
#include <cstring>
#include <array>

#include "packet_sniffer_headers_handler.h"

namespace packet_sniffer_ip_reassembly
{
	// Overlap policy for conflicting fragments
	enum class IpOverlapPolicy
	{
		LastWins = 0,  // Later fragment overwrites earlier bytes
		FirstWins      // Earlier fragment preserved
	};

	// Configuration for IP reassembly (IPv4 + IPv6)
	struct IpReassemblyConfig
	{
		size_t maxPacketBytes = 2 * 1024 * 1024; // Maximum allowed reassembled packet size
		int    fragmentTimeoutSec = 30;          // Idle timeout for fragment context
		IpOverlapPolicy overlapPolicy = IpOverlapPolicy::LastWins;
	};

	// Key identifying a fragmented IPv4 or IPv6 packet
	// IPv4: src/dst/id/proto; IPv6: src6/dst6/id(32-bit)/proto (proto = Fragment header's "Next Header")
	struct IpFragKey
	{
		bool isIPv6{ false };
		uint32_t src4{ 0 }, dst4{ 0 };
		std::array<uint8_t, 16> src6{}, dst6{};
		uint32_t id{ 0 };    // IPv4: 16-bit stored in low 16 bits; IPv6: full 32-bit Identification
		uint8_t  proto{ 0 }; // Upper-layer protocol (IPv4: header protocol; IPv6: Fragment header's Next Header)

		bool operator==(const IpFragKey& o) const
		{
			if (isIPv6 != o.isIPv6) return false;
			if (id != o.id || proto != o.proto) return false;
			if (isIPv6) return src6 == o.src6 && dst6 == o.dst6;
			return src4 == o.src4 && dst4 == o.dst4;
		}
	};

	struct IpFragKeyHash
	{
		size_t operator()(const IpFragKey& k) const
		{
			uint64_t h = 1469598103934665603ULL;
			auto mix = [&](uint64_t v) { h ^= v; h *= 1099511628211ULL; };
			if (k.isIPv6)
			{
				// Hash IPv6 src/dst bytes
				for (int i = 0; i < 16; ++i)
				{
					mix(((uint64_t)k.src6[i] << 8) ^ k.dst6[i]);
				}
			}
			else
			{
				mix((uint64_t)k.src4 << 32 | k.dst4);
			}
			mix((uint64_t)k.id << 16 | k.proto);
			return static_cast<size_t>(h);
		}
	};

	// Fragment context holding header and payload pieces
	struct IpFragContext
	{
		int64_t lastActiveSec = 0;                 // Last activity (Unix seconds)
		std::optional<size_t> totalPayloadSize;    // Total payload size when last fragment seen
		std::optional<size_t> firstHdrLen;         // IPv4 IHL or IPv6 header length (always 40)
		std::vector<uint8_t>  firstIpHeader;       // Original IP header of the first fragment (IPv4 header, or IPv6 header with NextHeader=Fragment)

		// IPv6-specific: upper-layer protocol from Fragment header (Next Header), used to fix IPv6 header on completion
		std::optional<uint8_t> ipv6UpperProto;

		// Sparse payload fragments: payload offset -> data
		std::map<uint32_t, std::vector<uint8_t>> chunks;

		// Contiguous payload buffer once allocated
		bool bufferAllocated = false;
		std::vector<uint8_t> assembledPayload;

		// Coverage bitmap: 0 = hole, 1 = filled
		std::vector<uint8_t> coverage;
	};

	// IP reassembly (IPv4 + IPv6)
	class IpReassembly
	{
	public:
		explicit IpReassembly(IpReassemblyConfig par_cfg = {}) : m_cfg(par_cfg) {}

		void Clear() { m_frags.clear(); }

		// Handle an IPv4 L3 buffer (header+payload)
		// Returns full reassembled L3 buffer or empty if incomplete
		std::vector<uint8_t> HandleFragmentIPv4(const packet_sniffer_headers_handler::PacketMeta& meta
			, const uint8_t* ipv4Start
			, size_t ipv4Len
		)
		{
			// Basic header checks
			if (!ipv4Start || ipv4Len < 20) return {};
			uint8_t ihl = (ipv4Start[0] & 0x0F) * 4;
			if (ihl < 20 || ipv4Len < ihl) return {};

			// Extract fundamental IPv4 fields
			uint16_t totalLen = packet_sniffer_headers_handler::Be16(ipv4Start + 2);
			if (totalLen > ipv4Len) totalLen = uint16_t(ipv4Len); // safety cap

			uint16_t flagsFrag = packet_sniffer_headers_handler::Be16(ipv4Start + 6);
			uint16_t fragUnits = (flagsFrag & 0x1FFF);
			uint32_t fragOffset = uint32_t(fragUnits) * 8;
			bool moreFragments = (flagsFrag & 0x2000) != 0;

			uint32_t src = packet_sniffer_headers_handler::Be32(ipv4Start + 12);
			uint32_t dst = packet_sniffer_headers_handler::Be32(ipv4Start + 16);
			uint16_t id16 = packet_sniffer_headers_handler::Be16(ipv4Start + 4);
			uint8_t  proto = ipv4Start[9];

			IpFragKey key{};
			key.isIPv6 = false;
			key.src4 = src; key.dst4 = dst;
			key.id = id16; // store 16-bit in low bits
			key.proto = proto;

			auto& ctx = m_frags[key];
			ctx.lastActiveSec = meta.ts.tv_sec;

			const uint8_t* payload = ipv4Start + ihl;
			size_t payloadLen = totalLen >= ihl ? (totalLen - ihl) : 0;

			// Capture first header (used when building the final packet)
			if (!ctx.firstHdrLen.has_value())
			{
				ctx.firstHdrLen = ihl;
				ctx.firstIpHeader.assign(ipv4Start, ipv4Start + ihl);
			}

			// If last fragment, learn total payload size
			size_t tentativeEnd = fragOffset + payloadLen;
			if (!moreFragments)
			{
				ctx.totalPayloadSize = tentativeEnd;
			}

			// Store fragment chunk
			if (payloadLen > 0)
			{
				ctx.chunks[fragOffset] = std::vector<uint8_t>(payload, payload + payloadLen);
			}

			// If know total payload size and didn't allocate yet, allocate contiguous buffer
			if (ctx.totalPayloadSize.has_value() && !ctx.bufferAllocated)
			{
				size_t total = ctx.totalPayloadSize.value();
				if (total == 0 || total > m_cfg.maxPacketBytes)
				{
					m_frags.erase(key);
					return {};
				}
				ctx.assembledPayload.assign(total, 0);
				ctx.coverage.assign(total, 0);
				ctx.bufferAllocated = true;
			}

			// If buffer allocated, apply all chunks according to overlap policy
			if (ctx.bufferAllocated)
			{
				ApplyChunksWithPolicy(ctx);
				// Check completeness
				if (IsComplete(ctx))
				{
					auto full = MakeFullPacketIPv4(ctx);
					m_frags.erase(key);
					return full;
				}
			}

			// Not complete yet
			return {};
		}

		// Handle an IPv6 fragment
		// ip6 - parsed IPv6 header (NextHeader == 44 for Fragment)
		// fragHdr - pointer to Fragment header (8 bytes), fragLen must be >= 8
		// payload - fragment payload bytes immediately following Fragment header
		// Returns full reassembled IPv6 L3 buffer (IPv6 header + upper-layer payload) or empty if incomplete
		std::vector<uint8_t> HandleFragmentIPv6(const packet_sniffer_headers_handler::PacketMeta& meta
			, const packet_sniffer_headers_handler::IPv6Header& ip6
			, const uint8_t* fragHdr
			, size_t fragLen
			, const uint8_t* payload
			, size_t plen
		)
		{
			if (fragLen < 8) return {};

			// IPv6 Fragment header layout (RFC 8200):
			// byte 0:  Next Header (upper-layer)
			// byte 1:  Reserved
			// bytes 2-3: Fragment Offset (13 bits), Res (2 bits), M flag (1 bit)
			// bytes 4-7: Identification (32-bit)
			uint8_t upperNH = fragHdr[0];
			uint16_t offResM = packet_sniffer_headers_handler::Be16(fragHdr + 2);
			uint32_t ident = packet_sniffer_headers_handler::Be32(fragHdr + 4);

			uint32_t fragOffset = uint32_t((offResM >> 3) & 0x1FFF) * 8;
			bool moreFragments = (offResM & 0x1) != 0;

			IpFragKey key{};
			key.isIPv6 = true;
			key.src6 = ip6.src;
			key.dst6 = ip6.dst;
			key.id = ident;
			key.proto = upperNH;

			auto& ctx = m_frags[key];
			ctx.lastActiveSec = meta.ts.tv_sec;

			// Capture first IPv6 header (used when building the final packet)
			if (!ctx.firstHdrLen.has_value())
			{
				// Store original IPv6 header (40 bytes) with NextHeader==Fragment(44)
				ctx.firstHdrLen = 40;
				ctx.firstIpHeader.resize(40);
				// Serialize IPv6 header fields into raw header buffer
				// verClassFlow (32-bit), payloadLen (16-bit), nextHeader (8), hopLimit (8), src(16), dst(16)
				uint32_t vcf = ip6.verClassFlow;
				ctx.firstIpHeader[0] = uint8_t(vcf >> 24);
				ctx.firstIpHeader[1] = uint8_t((vcf >> 16) & 0xFF);
				ctx.firstIpHeader[2] = uint8_t((vcf >> 8) & 0xFF);
				ctx.firstIpHeader[3] = uint8_t(vcf & 0xFF);
				// payloadLen (will be updated on completion)
				ctx.firstIpHeader[4] = uint8_t(ip6.payloadLen >> 8);
				ctx.firstIpHeader[5] = uint8_t(ip6.payloadLen & 0xFF);
				// nextHeader (currently 44 - Fragment)
				ctx.firstIpHeader[6] = 44;
				// hopLimit
				ctx.firstIpHeader[7] = ip6.hopLimit;
				// src
				std::memcpy(ctx.firstIpHeader.data() + 8, ip6.src.data(), 16);
				// dst
				std::memcpy(ctx.firstIpHeader.data() + 24, ip6.dst.data(), 16);
				// Remember upper-layer proto to fix header later
				ctx.ipv6UpperProto = upperNH;
			}

			// If last fragment, learn total payload size
			size_t tentativeEnd = fragOffset + plen;
			if (!moreFragments)
			{
				ctx.totalPayloadSize = tentativeEnd;
			}

			// Store fragment chunk
			if (plen > 0)
			{
				ctx.chunks[fragOffset] = std::vector<uint8_t>(payload, payload + plen);
			}

			// If know total payload size and didn't allocate yet, allocate contiguous buffer
			if (ctx.totalPayloadSize.has_value() && !ctx.bufferAllocated)
			{
				size_t total = ctx.totalPayloadSize.value();
				if (total == 0 || total > m_cfg.maxPacketBytes)
				{
					m_frags.erase(key);
					return {};
				}
				ctx.assembledPayload.assign(total, 0);
				ctx.coverage.assign(total, 0);
				ctx.bufferAllocated = true;
			}

			// If buffer allocated, apply all chunks according to overlap policy
			if (ctx.bufferAllocated)
			{
				ApplyChunksWithPolicy(ctx);
				// Check completeness
				if (IsComplete(ctx))
				{
					auto full = MakeFullPacketIPv6(ctx);
					m_frags.erase(key);
					return full;
				}
			}

			// Not complete yet
			return {};
		}

		// Purge idle fragment contexts
		void PurgeIdle(int64_t nowSec)
		{
			for (auto it = m_frags.begin(); it != m_frags.end(); )
			{
				if ((nowSec - it->second.lastActiveSec) > m_cfg.fragmentTimeoutSec)
				{
					it = m_frags.erase(it);
				}
				else
				{
					++it;
				}
			}
		}

		// Force reset a specific fragmented packet context
		void Reset(const IpFragKey& key)
		{
			m_frags.erase(key);
		}

		// Get IpReassemblyConfig
		IpReassemblyConfig GetConfig()
		{
			return m_cfg;
		}

		// Set IpReassemblyConfig
		void SetConfig(IpReassemblyConfig& par_cfg)
		{
			m_cfg = par_cfg;
		}

	private:
		// Apply sparse chunks into the contiguous buffer using overlap policy
		void ApplyChunksWithPolicy(IpFragContext& ctx)
		{
			for (const auto& kv : ctx.chunks)
			{
				uint32_t off = kv.first;
				const auto& data = kv.second;
				if (off >= ctx.assembledPayload.size()) continue;
				size_t copyLen = std::min<size_t>(data.size(), ctx.assembledPayload.size() - off);

				uint8_t* dst = ctx.assembledPayload.data() + off;
				uint8_t* cov = ctx.coverage.data() + off;

				if (m_cfg.overlapPolicy == IpOverlapPolicy::LastWins)
				{
					// Overwrite bytes and mark covered
					std::memcpy(dst, data.data(), copyLen);
					std::memset(cov, 1, copyLen);
				}
				else
				{
					// FirstWins: only write holes (coverage==0)
					for (size_t i = 0; i < copyLen; ++i)
					{
						if (cov[i] == 0)
						{
							dst[i] = data[i];
							cov[i] = 1;
						}
					}
				}
			}
		}

		// Completeness check: all payload bytes must be covered
		bool IsComplete(const IpFragContext& ctx) const
		{
			if (ctx.coverage.empty())
			{
				return false;
			}
			for (uint8_t b : ctx.coverage)
			{
				if (b == 0)
				{
					return false;
				}
			}
			return true;
		}

		// Build a full IPv4 L3 buffer: header + reassembled payload
		std::vector<uint8_t> MakeFullPacketIPv4(const IpFragContext& ctx) const
		{
			auto ipHdr = ctx.firstIpHeader;
			if (ipHdr.size() < 20) return {}; // safety

			// Update Total Length = IHL + payload size
			uint16_t newTotal = uint16_t(ctx.firstHdrLen.value() + ctx.assembledPayload.size());
			ipHdr[2] = uint8_t(newTotal >> 8);
			ipHdr[3] = uint8_t(newTotal & 0xFF);

			// Clear flags/offset (set DF=0, MF=0, offset=0)
			ipHdr[6] = 0;
			ipHdr[7] = 0;

			// Reset header checksum to 0 (could recalc if needed)
			ipHdr[10] = 0;
			ipHdr[11] = 0;

			std::vector<uint8_t> full;
			full.reserve(ipHdr.size() + ctx.assembledPayload.size());
			full.insert(full.end(), ipHdr.begin(), ipHdr.end());
			full.insert(full.end(), ctx.assembledPayload.begin(), ctx.assembledPayload.end());
			return full;
		}

		// Build a full IPv6 L3 buffer: header + reassembled payload (without Fragment header)
		std::vector<uint8_t> MakeFullPacketIPv6(const IpFragContext& ctx) const
		{
			auto ipHdr = ctx.firstIpHeader;
			if (ipHdr.size() < 40) return {}; // IPv6 base header

			// Set IPv6 Payload Length = reassembled payload size
			uint16_t newPayloadLen = uint16_t(ctx.assembledPayload.size());
			ipHdr[4] = uint8_t(newPayloadLen >> 8);
			ipHdr[5] = uint8_t(newPayloadLen & 0xFF);

			// Fix NextHeader to the upper-layer protocol (taken from Fragment header)
			if (ctx.ipv6UpperProto.has_value())
			{
				ipHdr[6] = ctx.ipv6UpperProto.value();
			}

			std::vector<uint8_t> full;
			full.reserve(ipHdr.size() + ctx.assembledPayload.size());
			full.insert(full.end(), ipHdr.begin(), ipHdr.end());
			full.insert(full.end(), ctx.assembledPayload.begin(), ctx.assembledPayload.end());
			return full;
		}

	private:
		IpReassemblyConfig m_cfg;
		std::unordered_map<IpFragKey, IpFragContext, IpFragKeyHash> m_frags;
	};
}

#endif // !PACKET_SNIFFER_IP_REASSEMBLY_H
