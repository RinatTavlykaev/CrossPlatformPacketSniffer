#pragma once
#ifndef PACKET_SNIFFER_TCP_REASSEMBLY_H
#define PACKET_SNIFFER_TCP_REASSEMBLY_H

#include <unordered_map>
#include <map>
#include <vector>
#include <tuple>
#include <chrono>
#include <functional>
#include <optional>
#include <array>

#include "packet_sniffer_headers_handler.h"

namespace packet_sniffer_tcp_reassembly
{
	// Configuration for TCP reassembly
	struct TcpReassemblyConfig
	{
		size_t maxStreamBytes = 8 * 1024 * 1024; // Maximum contiguous buffer per direction
		int    idleTimeoutSec = 120;             // Idle timeout for stream eviction
		size_t maxOutOfOrderSegments = 4096;     // Maximum stored out-of-order segments
		bool   respectWindow = false;            // Placeholder for TCP window logic (not used)
	};

	// Key identifying a TCP stream (4-tuple), supporting IPv4 and IPv6
	struct TcpStreamKey
	{
		bool isIPv6{ false };
		std::array<uint8_t, 16> srcIp6{};
		std::array<uint8_t, 16> dstIp6{};
		uint32_t srcIp4{ 0 };
		uint32_t dstIp4{ 0 };
		uint16_t srcPort{ 0 };
		uint16_t dstPort{ 0 };

		bool operator==(const TcpStreamKey& o) const
		{
			if (isIPv6 != o.isIPv6) return false;
			if (srcPort != o.srcPort || dstPort != o.dstPort) return false;
			if (isIPv6) return srcIp6 == o.srcIp6 && dstIp6 == o.dstIp6;
			return srcIp4 == o.srcIp4 && dstIp4 == o.dstIp4;
		}

		bool operator<(const TcpStreamKey& o) const
		{
			if (isIPv6 != o.isIPv6) return isIPv6 < o.isIPv6; // false < true -> IPv4 < IPv6
			if (isIPv6)
			{
				if (srcIp6 != o.srcIp6) return srcIp6 < o.srcIp6;
				if (dstIp6 != o.dstIp6) return dstIp6 < o.dstIp6;
			}
			else
			{
				if (srcIp4 != o.srcIp4) return srcIp4 < o.srcIp4;
				if (dstIp4 != o.dstIp4) return dstIp4 < o.dstIp4;
			}
			if (srcPort != o.srcPort) return srcPort < o.srcPort;
			return dstPort < o.dstPort;
		}
	};

	// Hash for TcpStreamKey
	struct TcpStreamKeyHash
	{
		size_t operator()(const TcpStreamKey& k) const
		{
			uint64_t h = 1469598103934665603ULL;
			auto mix = [&](uint64_t v) { h ^= v; h *= 1099511628211ULL; };

			if (k.isIPv6)
			{
				// Hash all 16 bytes of src and dst IPv6 addresses
				const uint8_t* s = k.srcIp6.data();
				const uint8_t* d = k.dstIp6.data();
				for (int i = 0; i < 16; i += 8)
				{
					uint64_t sv = 0, dv = 0;
					for (int j = 0; j < 8; ++j)
					{
						sv = (sv << 8) | s[i + j];
						dv = (dv << 8) | d[i + j];
					}
					mix(sv ^ dv);
				}
			}
			else
			{
				mix((uint64_t)k.srcIp4 << 32 | k.dstIp4);
			}
			mix((uint64_t)k.srcPort << 16 | k.dstPort);
			return static_cast<size_t>(h);
		}
	};

	// Directional data for one side of the stream
	struct TcpDirection
	{
		// Next expected TCP sequence number (32-bit space)
		std::optional<uint32_t> nextSeq;

		// Absolute logical position in the contiguous buffer corresponding to reassembled[0]
		// Increases when the beginning of the buffer is trimmed to enforce limits
		uint64_t baseSeqPos = 0;

		// Out-of-order segments: seq -> bytes (stored raw; normalized against nextSeq on insert)
		std::map<uint32_t, std::vector<uint8_t>> ooo;

		// Contiguous data buffer for this direction
		std::vector<uint8_t> reassembled;

		// Activity and closure flags
		int64_t lastActiveSec = 0;
		bool finSeen = false;
		bool rstSeen = false;
	};

	// Stream object containing both directions
	struct TcpStream
	{
		TcpDirection c2s; // client -> server
		TcpDirection s2c; // server -> client
		bool opened = false;
		bool closed = false;
		bool clientToServerFixed = false; // true once SYN/SYN+ACK direction is determined
		bool clientIsSrc = true;          // true if the source endpoint is the client
		TcpReassemblyConfig cfg;
		TcpStreamKey key{};
	};

	// Event callbacks
	struct TcpReassemblyEvents
	{
		std::function<void(const TcpStreamKey&)> onStreamOpen;
		std::function<void(const TcpStreamKey&)> onStreamClose;
		std::function<void(const TcpStreamKey&, bool dir, const uint8_t* data, size_t len)> onDataAvailable;
	};

	// TCP reassembly (IPv4 + IPv6)
	class TcpReassembly
	{
	public:
		explicit TcpReassembly(TcpReassemblyConfig par_cfg = {}, TcpReassemblyEvents par_ev = {})
			: m_cfg(par_cfg), m_ev(std::move(par_ev)) {}

		void Clear() { m_streams.clear(); }

		// Handle one TCP segment for IPv4
		void HandleSegment(const packet_sniffer_headers_handler::PacketMeta& meta
			, const packet_sniffer_headers_handler::IPv4Header& ip
			, const packet_sniffer_headers_handler::TCPHeader& tcp
			, const uint8_t* payload
			, size_t plen
			, bool clientToServer
		)
		{
			TcpStreamKey key{};
			key.isIPv6 = false;
			key.srcIp4 = ip.src;
			key.dstIp4 = ip.dst;
			key.srcPort = tcp.srcPort;
			key.dstPort = tcp.dstPort;
			HandleSegmentImpl(meta, key, tcp, payload, plen, clientToServer);
		}

		// Handle one TCP segment for IPv6
		void HandleSegment(const packet_sniffer_headers_handler::PacketMeta& meta
			, const packet_sniffer_headers_handler::IPv6Header& ip6
			, const packet_sniffer_headers_handler::TCPHeader& tcp
			, const uint8_t* payload
			, size_t plen
			, bool clientToServer
		)
		{
			TcpStreamKey key{};
			key.isIPv6 = true;
			key.srcIp6 = ip6.src;
			key.dstIp6 = ip6.dst;
			key.srcPort = tcp.srcPort;
			key.dstPort = tcp.dstPort;
			HandleSegmentImpl(meta, key, tcp, payload, plen, clientToServer);
		}

		// Get reassembled buffer for a direction
		const std::vector<uint8_t>& GetStream(const TcpStreamKey& key, bool c2s) const
		{
			static const std::vector<uint8_t> empty;
			auto it = m_streams.find(key);
			if (it == m_streams.end()) return empty;
			return c2s ? it->second.c2s.reassembled : it->second.s2c.reassembled;
		}

		// Get base logical position for contiguous buffer (optional utility)
		uint64_t GetBaseSeqPos(const TcpStreamKey& key, bool c2s) const
		{
			auto it = m_streams.find(key);
			if (it == m_streams.end()) return 0;
			return c2s ? it->second.c2s.baseSeqPos : it->second.s2c.baseSeqPos;
		}

		// Purge idle streams (calls onStreamClose and erases)
		void PurgeIdle(int64_t nowSec)
		{
			for (auto it = m_streams.begin(); it != m_streams.end(); )
			{
				auto& s = it->second;
				int64_t last = std::max<int64_t>(s.c2s.lastActiveSec, s.s2c.lastActiveSec);
				if (last > 0 && (nowSec - last) > m_cfg.idleTimeoutSec)
				{
					if (s.opened && m_ev.onStreamClose)
					{
						m_ev.onStreamClose(it->first);
					}
					it = m_streams.erase(it);
				}
				else
				{
					++it;
				}
			}
		}

		// Get TcpReassemblyConfig
		TcpReassemblyConfig GetConfig()
		{
			return m_cfg;
		}

		// Set TcpReassemblyConfig
		void SetConfig(TcpReassemblyConfig& par_cfg)
		{
			m_cfg = par_cfg;
		}

	private:
		// 32-bit TCP sequence comparisons handling wrap-around
		static inline bool lt32(uint32_t a, uint32_t b) { return int32_t(a - b) < 0; }
		static inline bool le32(uint32_t a, uint32_t b) { return int32_t(a - b) <= 0; }
		static inline bool gt32(uint32_t a, uint32_t b) { return int32_t(a - b) > 0; }
		static inline bool ge32(uint32_t a, uint32_t b) { return int32_t(a - b) >= 0; }

		void HandleSegmentImpl(const packet_sniffer_headers_handler::PacketMeta& meta
			, const TcpStreamKey& key
			, const packet_sniffer_headers_handler::TCPHeader& tcp
			, const uint8_t* payload
			, size_t plen
			, bool clientToServerGuess
		)
		{
			auto& s = m_streams[key];
			s.cfg = m_cfg;
			s.key = key;

			// --- Fix direction on first packet ---
			// After this, direction is fixed for the lifetime of the stream

			if (!s.clientToServerFixed && (tcp.flags & 0x02)) // SYN seen
			{
				if (!(tcp.flags & 0x10))
				{
					s.clientIsSrc = true;  // SYN without ACK: client->server
				}
				else
				{
					s.clientIsSrc = false; // SYN+ACK: server->client
				}
				s.clientToServerFixed = true;
			}
			else if (!s.clientToServerFixed && plen > 0) // SYN not seen -> heuristics
			{
				if (packet_sniffer_headers_handler::LooksLikeHttpRequest(payload, plen))
				{
					s.clientIsSrc = true;  // HTTP request: client->server
				}
				else if (packet_sniffer_headers_handler::LooksLikeHttpResponse(payload, plen))
				{
					s.clientIsSrc = false; // HTTP response: server->client
				}
				else
				{
					// Check well-known ports
					uint16_t sport = tcp.srcPort;
					uint16_t dport = tcp.dstPort;
					if (dport == 80 || dport == 443 || dport == 25 || dport == 21 || dport == 22)
					{
						s.clientIsSrc = true;  // client->server
					}
					else if (sport == 80 || sport == 443 || sport == 25 || sport == 21 || sport == 22)
					{
						s.clientIsSrc = false; // server->client
					}
					else
					{
						// fallback: srcPort > dstPort usually means client->server
						s.clientIsSrc = (tcp.srcPort > tcp.dstPort);
					}
				}
				s.clientToServerFixed = true;
			}

			// Copy the input guess into a local variable
			bool clientToServer = clientToServerGuess;
			// Override with fixed direction if already known
			if (s.clientToServerFixed)
			{
				clientToServer = s.clientIsSrc;
			}

			auto& dir = clientToServer ? s.c2s : s.s2c;
			dir.lastActiveSec = meta.ts.tv_sec;

			if (!s.opened && plen > 0)
			{
				s.opened = true;
				if (m_ev.onStreamOpen)
				{
					m_ev.onStreamOpen(key);
				}
			}

			if (tcp.flags & 0x01) dir.finSeen = true; // FIN
			if (tcp.flags & 0x04) dir.rstSeen = true; // RST

			ProcessSegment(dir, tcp.seq, payload, plen, key, clientToServer);

			// If both directions have FIN/RST, close and erase stream
			if ((s.c2s.finSeen || s.c2s.rstSeen) && (s.s2c.finSeen || s.s2c.rstSeen))
			{
				s.closed = true;
				if (m_ev.onStreamClose)
				{
					m_ev.onStreamClose(key);
				}
				m_streams.erase(key);
				return;
			}

			EnforceLimits(s.c2s);
			EnforceLimits(s.s2c);
		}

		// Normalize a segment against next expected position: cut delivered prefix
		static void NormalizeAgainstNext(uint32_t nextSeq, uint32_t& segSeq, const uint8_t*& payload, size_t& plen)
		{
			if (plen == 0) return;

			// Entirely before nextSeq -> duplicate
			if (le32(segSeq + uint32_t(plen), nextSeq))
			{
				plen = 0;
				return;
			}
			// Partial overlap with nextSeq: cut prefix
			if (lt32(segSeq, nextSeq) && gt32(segSeq + uint32_t(plen), nextSeq))
			{
				size_t cut = size_t(nextSeq - segSeq);
				if (cut < plen)
				{
					payload += cut;
					plen -= cut;
					segSeq = nextSeq;
				}
			}
		}

		void ProcessSegment(TcpDirection& dir, uint32_t seq, const uint8_t* payload, size_t plen, const TcpStreamKey& key, bool c2s)
		{
			if (plen == 0) return;

			// Initialize stream on first data segment
			if (!dir.nextSeq.has_value())
			{
				Append(dir.reassembled, payload, plen);
				dir.nextSeq = seq + uint32_t(plen);
				FlushContiguous(dir, key, c2s, dir.reassembled.size() - plen, plen);
				GlueFromOOO(dir, key, c2s);
				return;
			}

			uint32_t nxt = dir.nextSeq.value();

			// Duplicate or fully before nextSeq
			if (le32(seq + uint32_t(plen), nxt)) return;

			// Exact next
			if (!lt32(seq, nxt) && !gt32(seq, nxt))
			{
				Append(dir.reassembled, payload, plen);
				dir.nextSeq = nxt + uint32_t(plen);
				FlushContiguous(dir, key, c2s, dir.reassembled.size() - plen, plen);
				GlueFromOOO(dir, key, c2s);
				return;
			}

			// Partial overlap with nextSeq: cut prefix and append tail
			if (lt32(seq, nxt) && gt32(seq + uint32_t(plen), nxt))
			{
				size_t offset = nxt - seq;
				Append(dir.reassembled, payload + offset, plen - offset);
				dir.nextSeq = nxt + uint32_t(plen - offset);
				FlushContiguous(dir, key, c2s, dir.reassembled.size() - (plen - offset), plen - offset);
				GlueFromOOO(dir, key, c2s);
				return;
			}

			// Out-of-order: normalize against next, store if any bytes remain
			if (dir.ooo.size() < m_cfg.maxOutOfOrderSegments)
			{
				uint32_t sseq = seq;
				const uint8_t* p = payload;
				size_t n = plen;
				NormalizeAgainstNext(nxt, sseq, p, n);
				if (n > 0)
				{
					dir.ooo[sseq] = std::vector<uint8_t>(p, p + n);
				}
			}
		}

		void GlueFromOOO(TcpDirection& dir, const TcpStreamKey& key, bool c2s)
		{
			for (;;)
			{
				auto it = dir.nextSeq.has_value() ? dir.ooo.find(dir.nextSeq.value()) : dir.ooo.end();
				if (it == dir.ooo.end()) break;
				Append(dir.reassembled, it->second.data(), it->second.size());
				FlushContiguous(dir, key, c2s, dir.reassembled.size() - it->second.size(), it->second.size());
				dir.nextSeq = dir.nextSeq.value() + uint32_t(it->second.size());
				dir.ooo.erase(it);
			}
		}

		void FlushContiguous(TcpDirection& dir, const TcpStreamKey& key, bool c2s, size_t startPos, size_t len)
		{
			if (!len || !m_ev.onDataAvailable) return;
			const uint8_t* data = dir.reassembled.data() + startPos;
			m_ev.onDataAvailable(key, c2s, data, len);
		}

		static void Append(std::vector<uint8_t>& dst, const uint8_t* p, size_t n)
		{
			dst.insert(dst.end(), p, p + n);
		}

		void EnforceLimits(TcpDirection& dir)
		{
			// Trim contiguous buffer if it exceeds maxStreamBytes
			if (dir.reassembled.size() > m_cfg.maxStreamBytes)
			{
				size_t keep = m_cfg.maxStreamBytes / 2;
				if (keep == 0)
				{
					dir.baseSeqPos += dir.reassembled.size();
					dir.reassembled.clear();
				}
				else
				{
					size_t drop = dir.reassembled.size() > keep ? (dir.reassembled.size() - keep) : 0;
					if (drop > 0)
					{
						dir.reassembled.erase(dir.reassembled.begin(), dir.reassembled.begin() + drop);
						dir.baseSeqPos += drop;
					}
				}
			}
			// Limit OOO segments count (drop farthest to keep nearest glue chance)
			while (dir.ooo.size() > m_cfg.maxOutOfOrderSegments)
			{
				auto it = std::prev(dir.ooo.end());
				dir.ooo.erase(it);
			}
		}

	private:
		TcpReassemblyConfig m_cfg;
		TcpReassemblyEvents m_ev;
		std::unordered_map<TcpStreamKey, TcpStream, TcpStreamKeyHash> m_streams;
	};
}

#endif // !PACKET_SNIFFER_TCP_REASSEMBLY_H
