#include "packet_sniffer_packet_handler.h"
#include "packet_sniffer.h"
#include "packet_sniffer_logger.h"

// Decode chunked
packet_sniffer_packet_handler::DecodeChunkedResult packet_sniffer_packet_handler::DecodeChunked(const std::vector<uint8_t>& in)
{
	DecodeChunkedResult out;
	out.status = packet_sniffer_packet_handler::DecodeChunkedStatus::Ok;
	out.message = "ok";

	size_t pos = 0;

	while (pos < in.size())
	{
		// find the end of a string with size
		auto it = std::find(in.begin() + pos, in.end(), '\n');

		if (it == in.end()) break;

		size_t lineEnd = it - in.begin();
		std::string hexLen(reinterpret_cast<const char*>(&in[pos]), lineEnd - pos);

		// remove CR
		if (!hexLen.empty() && hexLen.back() == '\r')
		{
			hexLen.pop_back();
		}

		size_t chunkLen = 0;
		try
		{
			chunkLen = std::stoul(hexLen, nullptr, 16);
		}
		catch (...)
		{
			out.status = packet_sniffer_packet_handler::DecodeChunkedStatus::Error;
			out.message = std::string("bad data: hexLen=\"") + hexLen + std::string("\"");
			break;
		}

		pos = lineEnd + 1; // skip LF

		if (chunkLen == 0) break;
		if (pos + chunkLen > in.size()) break;

		out.data.insert(out.data.end(), in.begin() + pos, in.begin() + pos + chunkLen);
		pos += chunkLen;

		// skip CRLF after data
		if (pos + 1 < in.size() && in[pos] == '\r' && in[pos + 1] == '\n')
		{
			pos += 2;
		}
	}

	if (out.data.empty() && out.status == packet_sniffer_packet_handler::DecodeChunkedStatus::Ok)
	{
		out.status = packet_sniffer_packet_handler::DecodeChunkedStatus::Error;
		out.message = "bad data";
	}

	return out;
}

// Decompress gzip
packet_sniffer_packet_handler::DecompressResult packet_sniffer_packet_handler::DecompressGzip(const uint8_t* src, size_t len)
{
	auto res = packet_sniffer_packet_handler::ZlibInflateStream(src, len, 15 + 16);

	if (res.status == packet_sniffer_packet_handler::DecompressStatus::Ok && len >= 8)
	{
		// ISIZE check
		uint32_t isize = src[len - 4] | (src[len - 3] << 8) | (src[len - 2] << 16) | (src[len - 1] << 24);
		if (isize != res.data.size())
		{
			res.status = packet_sniffer_packet_handler::DecompressStatus::Partial;
			res.complete = false;
			res.message = "gzip ISIZE mismatch";
		}
	}
	return res;
}

// Decompress deflate
packet_sniffer_packet_handler::DecompressResult packet_sniffer_packet_handler::DecompressDeflate(const uint8_t* src, size_t len)
{
	// Trying as zlib-wrapped
	auto tryInflate = [&](int windowBits) {
		return packet_sniffer_packet_handler::ZlibInflateStream(src, len, windowBits);
	};

	auto res = tryInflate(15);

	if (res.status == packet_sniffer_packet_handler::DecompressStatus::Error)
	{
		// fallback -> raw deflate
		auto res2 = tryInflate(-15);
		if (res2.status != packet_sniffer_packet_handler::DecompressStatus::Error)
		{
			return res2;
		}
	}
	return res;
}

// Decompress brotli
packet_sniffer_packet_handler::DecompressResult packet_sniffer_packet_handler::DecompressBrotli(const uint8_t * src, size_t len)
{
	DecompressResult res{};
	res.complete = false;
	res.status = packet_sniffer_packet_handler::DecompressStatus::Error;
	res.message = "";
	
	BrotliDecoderState* st = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);

	if (!st)
	{
		res.message = "BrotliDecoderCreateInstance() failed";
		return res;
	}

	const uint8_t* next_in = src;
	size_t avail_in = len;

	std::vector<uint8_t> out;
	uint8_t buf[64 * 1024];

	BrotliDecoderResult br;
	bool finished = false;

	while (true)
	{
		uint8_t * next_out = buf;
		size_t avail_out = sizeof(buf);

		br = BrotliDecoderDecompressStream(st, &avail_in, &next_in, &avail_out, &next_out, nullptr);

		size_t produced = sizeof(buf) - avail_out;
		packet_sniffer_packet_handler::AppendChunk(out, buf, produced);

		if (br == BROTLI_DECODER_RESULT_SUCCESS)
		{
			finished = true;
			break;
		}
		else if (br == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT)
		{
			// Если вход закончился - это обрезка
			// If the input is over -> truncated
			if (avail_in == 0)
			{
				break;
			}
			// Otherwise, the cycle will continue when another input signal appears (which is not present here)
			break;
		}
		else if (br == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT)
		{
			// The output buffer was small -> continue
			continue;
		}
		else
		{
			// BROTLI_DECODER_RESULT_ERROR
			const char* err = BrotliDecoderErrorString(BrotliDecoderGetErrorCode(st));
			BrotliDecoderDestroyInstance(st);
			res.data.clear();
			res.complete = false;
			res.status = packet_sniffer_packet_handler::DecompressStatus::Error;
			res.message = err ? err : "brotli error";
			return res;
		}
	}
	
	BrotliDecoderDestroyInstance(st);

	res.data = std::move(out);
	if (finished)
	{
		res.complete = true;
		res.status = packet_sniffer_packet_handler::DecompressStatus::Ok;
		res.message = "ok";
	}
	else
	{
		if (!res.data.empty())
		{
			res.complete = false;
			res.status = packet_sniffer_packet_handler::DecompressStatus::Partial;
			res.message = "truncated";
		}
		else
		{
			res.complete = false;
			res.status = packet_sniffer_packet_handler::DecompressStatus::Error;
			res.message = "truncated with no output";
		}
	}
	return res;
}

// Streamed inflate for zlib/deflate/gzip
// windowBits:
// 15+16 -> gzip
// 15    -> zlib-wrapped deflate
// -15   -> raw deflate
packet_sniffer_packet_handler::DecompressResult packet_sniffer_packet_handler::ZlibInflateStream(const uint8_t* src, size_t len, int windowBits)
{
	DecompressResult res{};
	res.complete = false;
	res.status = packet_sniffer_packet_handler::DecompressStatus::Error;
	res.message = "";

	z_stream zs{};
	zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
	zs.avail_in = static_cast<uInt>(len);

	int rc = inflateInit2(&zs, windowBits);
	if (rc != Z_OK)
	{
		res.message = "inflateInit2 failed";
		return res;
	}

	std::vector<uint8_t> out;
	uint8_t buf[64 * 1024];

	bool finished = false;
	while (true)
	{
		zs.next_out = buf;
		zs.avail_out = static_cast<uInt>(sizeof(buf));

		rc = inflate(&zs, Z_NO_FLUSH);

		if (rc == Z_STREAM_END)
		{
			// Completed stream
			size_t produced = sizeof(buf) - zs.avail_out;
			packet_sniffer_packet_handler::AppendChunk(out, buf, produced);
			finished = true;
			break;
		}
		else if (rc == Z_OK)
		{
			// More output produced; continue
			size_t produced = sizeof(buf) - zs.avail_out;
			packet_sniffer_packet_handler::AppendChunk(out, buf, produced);
			if (zs.avail_in == 0 && zs.avail_out == sizeof(buf))
			{
				// No more input and no progress: likely truncated input
				break;
			}
			continue;
		}
		else if (rc == Z_BUF_ERROR)
		{
			// No progress possible: either need more input or finished without Z_STREAM_END
			size_t produced = sizeof(buf) - zs.avail_out;
			packet_sniffer_packet_handler::AppendChunk(out, buf, produced);
			break; // treat as truncated if not finished
		}
		else
		{
			// Fatal error
			inflateEnd(&zs);
			res.data.clear();
			res.complete = false;
			res.status = packet_sniffer_packet_handler::DecompressStatus::Error;
			res.message = "inflate error";
			return res;
		}
	}
	
	inflateEnd(&zs);

	res.data = std::move(out);

	if (finished)
	{
		res.complete = true;
		res.status = packet_sniffer_packet_handler::DecompressStatus::Ok;
		res.message = "ok";
	}
	else
	{
		// Truncated but with partial output
		if (!res.data.empty())
		{
			res.complete = false;
			res.status = packet_sniffer_packet_handler::DecompressStatus::Partial;
			res.message = "truncated";
		}
		else
		{
			res.complete = false;
			res.status = packet_sniffer_packet_handler::DecompressStatus::Error;
			res.message = "truncated with no output";
		}
	}
	return res;
}

// Packet handler
void packet_sniffer_packet_handler::PacketSnifferPacketHandler::PacketHandler(u_char* par_info, const pcap_pkthdr* par_header, const u_char* par_packet)
{
	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();

	try
	{
		auto strPh = reinterpret_cast<packet_sniffer::structForPacketHandler*>(par_info);

		m_PacketMeta.ts = par_header->ts;
		m_PacketMeta.caplen = par_header->caplen;
		m_PacketMeta.len = par_header->len;
		m_PacketMeta.linkType = packet_sniffer_headers_handler::ToLinkType(pcap_datalink(strPh->m_ptrPacketSniffer->GetHandle()));

		m_ParsedHeaders = ParseLinkLayer(par_packet, m_PacketMeta.caplen, m_PacketMeta.linkType);
		m_ParsedL3L4 = ParseL3L4(m_ParsedHeaders, par_packet, m_PacketMeta.caplen);
		m_ParsedL7 = ParseL7(m_ParsedL3L4, par_packet, m_PacketMeta.caplen);
		m_info = strPh->m_info;

		try
		{
			Processing(m_PacketMeta, m_ParsedHeaders, m_ParsedL3L4, m_ParsedL7, m_info, par_packet);
		}
		catch (const std::exception& ex)
		{
			// Non-fatal: continue capture
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, "Error PacketSnifferPacketHandler::Processing(): " + std::string(ex.what()));
		}
	}
	catch (const std::exception& ex)
	{
		// Non-fatal: continue capture
		logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, "Error parsing packet header: " + std::string(ex.what()));
	}
}

void packet_sniffer_packet_handler::PacketSnifferPacketHandler::Processing(const packet_sniffer_headers_handler::PacketMeta& meta
	, const packet_sniffer_headers_handler::ParsedHeaders& ph
	, const packet_sniffer_headers_handler::ParsedL3L4& l3l4
	, const packet_sniffer_headers_handler::ParsedL7& l7
	, const std::string& info
	, const u_char* pkt
)
{
	m_oss.str("");
	m_oss.clear();

	if (!info.empty())
	{
		m_oss << "- New packet captured (" << info.c_str() << ") ------------------------------------------------------------------------------------" << std::endl;
	}
	else
	{
		m_oss << "- New packet captured ------------------------------------------------------------------------------------" << std::endl;
	}

	m_oss << "  ts=" << meta.ts.tv_sec << "." << meta.ts.tv_usec << " (" << packet_sniffer_packet_handler::FormatTimeStamp(meta) << ")"
		<< " caplen=" << meta.caplen << " len=" << meta.len
		<< " linkType=" << to_string(ph.linkType) << " (" << int(ph.linkType) << ")\n";

	if (ph.eth)
	{
		m_oss << "  Ethernet: " << packet_sniffer_headers_handler::MacToStr(ph.eth->src.data()) << " -> " << packet_sniffer_headers_handler::MacToStr(ph.eth->dst.data()) << " etherType=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << ph.eth->etherType;
		m_oss.flags(f);
		m_oss << "\n";
	}
	if (ph.vlan)
	{
		const auto& vl = *ph.vlan;
		if (vl.hasOuter || vl.hasInner)
		{
			auto decodeVlan = [](uint16_t tci) {
				unsigned pcp = (tci >> 13) & 0x7;
				unsigned dei = (tci >> 12) & 0x1;
				unsigned vid = tci & 0x0FFF;
				return std::tuple<unsigned, unsigned, unsigned>(pcp, dei, vid);
			};
			if (vl.hasOuter)
			{
				auto[pcp, dei, vid] = decodeVlan(vl.outerTCI);
				m_oss << "  VLAN outer: PCP=" << pcp << " DEI=" << dei << " VID=" << vid << "\n";
			}
			if (vl.hasInner)
			{
				auto[pcp, dei, vid] = decodeVlan(vl.innerTCI);
				m_oss << "  VLAN inner: PCP=" << pcp << " DEI=" << dei << " VID=" << vid << "\n";
			}
		}
	}
	if (!ph.mpls.empty())
	{
		m_oss << "  MPLS:";
		for (auto& ml : ph.mpls)
		{
			m_oss << " [" << ml.label << (ml.bottom ? "*" : "") << "]";
		}
		m_oss << "\n";
	}
	if (ph.eapol)
	{
		m_oss << "  EAPOL: type=" << int(ph.eapol->type) << " ver=" << int(ph.eapol->version) << "\n";
	}
	if (ph.wifiMac)
	{
		const auto& w = *ph.wifiMac;
		m_oss << "  WiFi: " << w.info.subtypeName << " type=" << int(w.type) << " subtype=" << int(w.subtype)
			<< " qos=" << (w.qos ? "1" : "0") << " hdrLen=" << w.macHeaderLen << "\n"
			<< "  addr1=" << packet_sniffer_headers_handler::MacToStr(w.addr1.data())
			<< " addr2=" << packet_sniffer_headers_handler::MacToStr(w.addr2.data())
			<< " addr3=" << packet_sniffer_headers_handler::MacToStr(w.addr3.data())
			<< (w.addr4present ? (" addr4=" + packet_sniffer_headers_handler::MacToStr(w.addr4.data())) : "") << "\n";
		if (!w.info.ssid.empty() || w.info.channel || !w.info.country.empty())
		{
			m_oss << " ";
			if (!w.info.ssid.empty())
			{
				m_oss << " SSID: " << w.info.ssid;
			}
			if (w.info.channel)
			{
				m_oss << " Channel: " << int(*(w.info.channel));
			}
			if (!w.info.country.empty())
			{
				m_oss << " Country: " << w.info.country;
			}
			m_oss << "\n";
		}
		if (!w.info.info.empty())
		{
			m_oss << "  " << w.info.info << "\n";
		}
		if (!w.info.supportedRates.empty())
		{
			m_oss << "  Supported Rates:";
			for (auto r : w.info.supportedRates)
			{
				double mbps = (r & 0x7F) * 0.5; // 802.11: value*0.5 Mbps
				bool basic = (r & 0x80);
				m_oss << " " << mbps << "Mbps" << (basic ? "(basic)" : "");
			}
			m_oss << "\n";
		}
	}
	if (ph.docsis)
	{
		m_oss << "  DOCSIS: srcSID=" << unsigned(ph.docsis->src) << " dstSID=" << unsigned(ph.docsis->dst) << "\n";
	}
	if (ph.pflog)
	{
		m_oss << "  PFLOG: if=" << ph.pflog->ifname
			<< " af=" << int(ph.pflog->af)
			<< " action=" << int(ph.pflog->action)
			<< " reason=" << int(ph.pflog->reason) << "\n";
	}
	if (ph.ipnet)
	{
		m_oss << "  IPNET: family=" << ph.ipnet->ipnet_family << " ifindex=" << ph.ipnet->ipnet_ifindex << " flags=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << ph.ipnet->ipnet_flags;
		m_oss.flags(f);
		m_oss << " hdrlen=" << ph.ipnet->ipnet_hdrlen << "\n";
	}

	if (l3l4.ipv4)
	{
		const auto& ip = *l3l4.ipv4;
		m_oss << "  IPv4" << (l3l4.ipv4Fragmented ? " (fragmented): " : ": ")
			<< packet_sniffer_headers_handler::Ip4ToStr(ip.src) << " -> " << packet_sniffer_headers_handler::Ip4ToStr(ip.dst)
			<< " proto=" << int(ip.protocol) << " ttl=" << int(ip.ttl) << "\n";
	}
	else if (l3l4.ipv6)
	{
		const auto& ip6 = *l3l4.ipv6;
		m_oss << "  IPv6" << (l3l4.ipv6Fragmented ? " (fragmented): " : ": ")
			<< packet_sniffer_headers_handler::Ip6ToStr(ip6.src.data(), packet_sniffer_headers_handler::Ip6Format::Full)
			<< " -> " << packet_sniffer_headers_handler::Ip6ToStr(ip6.dst.data(), packet_sniffer_headers_handler::Ip6Format::Full)
			<< " next=" << int(ip6.nextHeader) << " hop=" << int(ip6.hopLimit) << "\n";
	}
	else if (l3l4.arp)
	{
		const auto& a = *l3l4.arp;
		m_oss << "  ARP: op=" << a.oper
			<< " spa=" << packet_sniffer_headers_handler::MacToStr(a.sha.data()) << "(" << packet_sniffer_headers_handler::Ip4ToStr(a.spa) << ") -> "
			<< " tpa=" << packet_sniffer_headers_handler::MacToStr(a.tha.data()) << "(" << packet_sniffer_headers_handler::Ip4ToStr(a.tpa) << ")\n";
	}
	else if (l3l4.rarp)
	{
		const auto& ra = *l3l4.rarp;
		m_oss << "  RARP: op=" << ra.oper
			<< " spa=" << packet_sniffer_headers_handler::MacToStr(ra.sha.data()) << "(" << packet_sniffer_headers_handler::Ip4ToStr(ra.spa) << ") -> "
			<< " tpa=" << packet_sniffer_headers_handler::MacToStr(ra.tha.data()) << "(" << packet_sniffer_headers_handler::Ip4ToStr(ra.tpa) << ")\n";
	}

	if (l3l4.tcp)
	{
		const auto& t = *l3l4.tcp;
		m_oss << "  TCP: " << t.srcPort << " -> " << t.dstPort << " win=" << t.window;
		m_oss << " flags=(0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << int(t.flags);
		m_oss.flags(f);
		m_oss << ")";
		if (t.flags & 0x01) m_oss << " FIN";
		if (t.flags & 0x02) m_oss << " SYN";
		if (t.flags & 0x04) m_oss << " RST";
		if (t.flags & 0x08) m_oss << " PSH";
		if (t.flags & 0x10) m_oss << " ACK";
		if (t.flags & 0x20) m_oss << " URG";
		if (t.flags & 0x40) m_oss << " ECE";
		if (t.flags & 0x80) m_oss << " CWR";
		m_oss << "\n";
	}
	else if (l3l4.udp)
	{
		const auto& u = *l3l4.udp;
		m_oss << "  UDP: " << u.srcPort << " -> " << u.dstPort << " len=" << u.length << "\n";
	}
	else if (l3l4.icmp4)
	{
		m_oss << "  ICMPv4: type=" << int(l3l4.icmp4->type) << " code=" << int(l3l4.icmp4->code) << "\n";
	}
	else if (l3l4.icmp6)
	{
		m_oss << "  ICMPv6: type=" << int(l3l4.icmp6->type) << " code=" << int(l3l4.icmp6->code) << "\n";
	}
	else if (l3l4.sctp)
	{
		m_oss << "  SCTP: " << l3l4.sctp->srcPort << " -> " << l3l4.sctp->dstPort << " vtag=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << l3l4.sctp->verificationTag;
		m_oss.flags(f);
		m_oss << " chunks=" << l3l4.sctpChunks.size() << "\n";
	}

	if (l3l4.gre)
	{
		m_oss << "  GRE: protoType=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << l3l4.gre->protocolType;
		m_oss.flags(f);
		m_oss << " hdrLen=" << l3l4.gre->headerLen << "\n";
	}
	if (l3l4.ah)
	{
		m_oss << "  AH: next=" << int(l3l4.ah->nextHeader) << " spi=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << l3l4.ah->spi;
		m_oss.flags(f);
		m_oss << "\n";
	}
	if (l3l4.esp)
	{
		m_oss << "  ESP: spi=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << l3l4.esp->spi;
		m_oss.flags(f);
		m_oss << " seq=" << l3l4.esp->seq << "\n";
	}

	if (l7.dns)
	{
		const auto& d = *l7.dns;
		m_oss << "  DNS: id=" << d.header.id << " qd=" << d.header.qdCount << " an=" << d.header.anCount << "\n";
		for (const auto& q : d.questions)
		{
			m_oss << "    Q: " << q.qname << " type=" << q.qtype << " class=" << q.qclass << "\n";
		}
		for (const auto& rr : d.answers)
		{
			m_oss << "    AN: " << rr.name << " type=" << rr.type << " ttl=" << rr.ttl << " rdlen=" << rr.rdata.size() << "\n";
		}
	}
	if (l7.dhcp4)
	{
		const auto& dh = *l7.dhcp4;
		m_oss << "  DHCPv4: op=" << int(dh.header.op)
			<< " (" << packet_sniffer_headers_handler::GetDHCPv4HeaderOpName(dh.header.op) << ")"
			<< " xid=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << dh.header.xid;
		m_oss.flags(f);
		m_oss << " yiaddr=" << packet_sniffer_headers_handler::Ip4ToStr(dh.header.yiaddr) << " opts=" << dh.options.size() << "\n";
		for (const auto& opt : dh.options)
		{
			std::string optValueStr;
			if (!opt.value.empty())
			{
				switch (opt.code)
				{
				case 53: // DHCP Message Type
					optValueStr = std::to_string(opt.value[0]) + " (" + packet_sniffer_headers_handler::GetDHCPv4MessageType53Values(opt.value[0]) + ")";
					break;
				case 50: // Requested IP Address
					if (opt.value.size() == 4)
					{
						optValueStr = packet_sniffer_headers_handler::Ip4ToStr(packet_sniffer_headers_handler::Be32(opt.value.data()));
					}
					break;
				case 51: // IP Address Lease Time
					if (opt.value.size() == 4)
					{
						optValueStr = std::to_string(packet_sniffer_headers_handler::Be32(opt.value.data())) + "s";
					}
					break;
				case 54: // Server Identifier
					if (opt.value.size() == 4)
					{
						optValueStr = packet_sniffer_headers_handler::Ip4ToStr(packet_sniffer_headers_handler::Be32(opt.value.data()));
					}
					break;
				case 55: // Parameter Request List
				{
					std::ostringstream oss;
					for (size_t i = 0; i < opt.value.size(); ++i)
					{
						if (i) oss << ",";
						oss << int(opt.value[i]);
					}
					optValueStr = oss.str();
				}
					break;
				case 6: // DNS Servers
					if (opt.value.size() % 4 == 0)
					{
						std::ostringstream oss;
						for (size_t i = 0; i < opt.value.size(); i += 4)
						{
							if (i) oss << ",";
							oss << packet_sniffer_headers_handler::Ip4ToStr(packet_sniffer_headers_handler::Be32(opt.value.data() + i));
						}
						optValueStr = oss.str();
					}
					break;
				default:
					break;
				}
			}
			m_oss << "     Opt: code=" << int(opt.code) << " len=" << opt.value.size() << "\n";
			m_oss << "          name: " << packet_sniffer_headers_handler::GetDHCPv4OptionCodeName(opt.code) << "\n";
			if (!optValueStr.empty())
			{
				m_oss << "          value=" << optValueStr << "\n";
			}
		}
	}
	if (l7.dhcp6)
	{
		const auto& dh6 = *l7.dhcp6;
		m_oss << "  DHCPv6: msgType=" << int(dh6.header.msgType)
			<< " (" << packet_sniffer_headers_handler::GetDHCPv6HeaderMsgTypeName(dh6.header.msgType) << ")"
			<< " txid=0x";
		std::ios_base::fmtflags f(m_oss.flags());
		m_oss << std::hex << dh6.header.transactionId;
		m_oss.flags(f);
		m_oss << " opts=" << dh6.options.size() << "\n";
		for (const auto& opt : dh6.options)
		{
			std::string optValueStr;
			if (!opt.value.empty())
			{
				switch (opt.code)
				{
				case 6: // Option Request
					if (opt.value.size() % 2 == 0)
					{
						std::ostringstream oss;
						for (size_t i = 0; i < opt.value.size(); i += 2)
						{
							uint16_t reqCode = packet_sniffer_headers_handler::Be16(opt.value.data() + i);
							if (i) oss << ",";
							oss << reqCode;
						}
						optValueStr = oss.str();
					}
					break;
				case 23: // DNS Recursive Name Server
					if (opt.value.size() % 16 == 0)
					{
						std::ostringstream oss;
						for (size_t i = 0; i < opt.value.size(); i += 16)
						{
							if (i) oss << ",";
							oss << packet_sniffer_headers_handler::Ip6ToStr(opt.value.data() + i);
						}
						optValueStr = oss.str();
					}
					break;
				case 24: // Domain Search List
					optValueStr = std::string(reinterpret_cast<const char*>(opt.value.data()), opt.value.size());
					break;
				default:
					break;
				}
			}
			m_oss << "     Opt: code=" << opt.code << " (" << packet_sniffer_headers_handler::GetDHCPv6OptionCodeName(opt.code) << ") len=" << opt.value.size() << "\n";
			m_oss << "          desc: " << packet_sniffer_headers_handler::GetDHCPv6OptionCodeDesc(opt.code) << "\n";
			if (!optValueStr.empty())
			{
				m_oss << "          value=" << optValueStr << "\n";
			}
		}
	}
	if (l7.httpRequest)
	{
		m_oss << "  HTTP: request\n";
	}
	if (l7.httpResponse)
	{
		m_oss << "  HTTP: response\n";
	}
	if (l7.tlsSni)
	{
		m_oss << "  TLS SNI: " << l7.tlsSni->serverName << "\n";
	}
	if (l7.smtpBanner)
	{
		m_oss << "  SMTP: banner\n";
	}
	if (l7.ftpBanner)
	{
		m_oss << "  FTP: banner\n";
	}
	if (l7.sshBanner)
	{
		m_oss << "  SSH: banner\n";
	}

	// --- payload reassembly ---

	try
	{
		// --- IP reassembly ---
		if (l3l4.ipv4)
		{
			const uint8_t* ipv4Start = reinterpret_cast<const uint8_t*>(pkt + ph.l3Offset);
			size_t avail = (meta.caplen > ph.l3Offset) ? (meta.caplen - ph.l3Offset) : 0;
			// Protocol-declared total length (header + payload)
			uint16_t protoLen = packet_sniffer_headers_handler::Be16(ipv4Start + 2);
			// Clamp to captured bytes
			size_t ipv4Len = std::min<size_t>(protoLen, avail);

			auto full = m_ipReassembly.HandleFragmentIPv4(meta, ipv4Start, ipv4Len);

			if (!full.empty())
			{
				m_oss << "  [IPv4 reassembled packet length=" << full.size() << "]\n";

				// --- IPv4 payload preview from reassembled buffer ---
				if (m_PayloadOutputConfig.ipPreviewLen > 0)
				{
					// IPv4 header length from IHL nibble
					size_t hdrLen = 0;
					if (full.size() >= 20)
					{
						uint8_t ihl_units = full[0] & 0x0F;
						hdrLen = size_t(ihl_units) * 4;
					}
					if (hdrLen >= 20 && full.size() > hdrLen)
					{
						size_t plen = full.size() - hdrLen;
						size_t previewLen = std::min<size_t>(m_PayloadOutputConfig.ipPreviewLen, plen);
						if (previewLen > 0)
						{
							std::string preview(reinterpret_cast<const char*>(full.data() + hdrLen), previewLen);
							bool hasPrintable = false;
							for (char& c : preview)
							{
								if (std::isprint(static_cast<unsigned char>(c)))
								{
									hasPrintable = true;
								}
								else
								{
									c = '.';
								}
							}
							if (hasPrintable)
							{
								m_oss << "  [IPv4 payload preview: " << preview << (plen > previewLen ? "..." : "") << "]\n";
							}
							else
							{
								// Hex-dump for binary data
								std::ostringstream hexDump;
								hexDump << std::hex << std::setfill('0');
								for (size_t i = 0; i < previewLen; ++i)
								{
									hexDump << std::setw(2) << static_cast<unsigned>(static_cast<unsigned char>(full[hdrLen + i]));
									if (i != previewLen - 1)
									{
										hexDump << " ";
									}
								}
								m_oss << "  [IPv4 payload preview: [binary data] HEX(" << hexDump.str() << (plen > previewLen ? " ..." : "") << ")]\n";
							}
						}
					}
				}
				// --- !!! IPv4 payload preview from reassembled buffer ---

				// --- TCP (IPv4) reassembly (fragmented packets) ---
				if (l3l4.ipv4Fragmented)
				{
					try
					{
						packet_sniffer_headers_handler::ParsedHeaders ph_2{};
						ph_2.linkType = packet_sniffer_headers_handler::LinkType::Raw;
						ph_2.l2HeaderLen = 0;
						ph_2.l3Offset = 0;
						ph_2.l3ProtoGuess = packet_sniffer_headers_handler::L3Proto::IPv4;

						auto l3l4_2 = ParseL3L4(ph_2, full.data(), full.size());

						if (l3l4_2.tcp && l3l4_2.ipv4)
						{
							const uint8_t* payload = full.data() + l3l4_2.payloadOffset;
							size_t plen = (full.size() > l3l4_2.payloadOffset) ? (full.size() - l3l4_2.payloadOffset) : 0;
							bool clientToServerGuess = (l3l4_2.tcp->srcPort > l3l4_2.tcp->dstPort);
							m_tcpReassembly.HandleSegment(meta, *l3l4_2.ipv4, *l3l4_2.tcp, payload, plen, clientToServerGuess);
						}
					}
					catch (const std::exception& ex)
					{
						throw std::runtime_error(std::string("error re-parsing reassembled IPv4: ") + std::string(ex.what()));
					}
				}
				// --- !!! TCP (IPv4) reassembly (fragmented packets) ---
			}
		}
		else if (l3l4.ipv6 && l3l4.ipv6->nextHeader == 44) // Fragment Header
		{
			// IPv6 base header is always 40 bytes on the wire
			const size_t ipv6BaseHeaderLen = 40;
			const size_t l3Base = ph.l3Offset + ipv6BaseHeaderLen;

			// Bytes available in capture after the base header
			size_t availAfterBase = (meta.caplen > l3Base) ? (meta.caplen - l3Base) : 0;
			// Protocol-declared payload length (everything after base header)
			size_t protoPayloadLen = l3l4.ipv6->payloadLen;

			const uint8_t* fragHdr = pkt + l3Base;
			// Clamp fragLen to min(captured, protocol-declared)
			size_t fragLen = std::min<size_t>(protoPayloadLen, availAfterBase);

			// Fragment payload starts after 8-byte Fragment header
			const uint8_t* payload = fragHdr + 8;
			size_t protoFragDataLen = (protoPayloadLen >= 8) ? (protoPayloadLen - 8) : 0;
			size_t availAfterFragHdr = (fragLen >= 8) ? (fragLen - 8) : 0;
			size_t plen = std::min<size_t>(protoFragDataLen, availAfterFragHdr);

			auto full = m_ipReassembly.HandleFragmentIPv6(meta, *l3l4.ipv6, fragHdr, fragLen, payload, plen);

			if (!full.empty())
			{
				m_oss << "  [IPv6 reassembled packet length=" << full.size() << "]\n";

				// --- IPv6 payload preview from reassembled buffer ---
				if (m_PayloadOutputConfig.ipPreviewLen > 0)
				{
					const size_t hdrLen = 40; // IPv6 base header
					if (full.size() > hdrLen)
					{
						size_t plen2 = full.size() - hdrLen;
						size_t previewLen = std::min<size_t>(m_PayloadOutputConfig.ipPreviewLen, plen2);
						if (previewLen > 0)
						{
							std::string preview(reinterpret_cast<const char*>(full.data() + hdrLen), previewLen);
							bool hasPrintable = false;
							for (char& c : preview)
							{
								if (std::isprint(static_cast<unsigned char>(c)))
								{
									hasPrintable = true;
								}
								else
								{
									c = '.';
								}
							}
							if (hasPrintable)
							{
								m_oss << "  [IPv6 payload preview: " << preview << (plen2 > previewLen ? "..." : "") << "]\n";
							}
							else
							{
								// Hex-dump for binary data
								std::ostringstream hexDump;
								hexDump << std::hex << std::setfill('0');
								for (size_t i = 0; i < previewLen; ++i)
								{
									hexDump << std::setw(2) << static_cast<unsigned>(static_cast<unsigned char>(full[hdrLen + i]));
									if (i != previewLen - 1)
									{
										hexDump << " ";
									}
								}
								m_oss << "  [IPv6 payload preview: [binary data] HEX(" << hexDump.str() << (plen2 > previewLen ? " ..." : "") << ")]\n";
							}
						}
					}
				}
				// --- !!! IPv6 payload preview from reassembled buffer ---

				// --- TCP (IPv6) reassembly (fragmented packets) ---
				if (l3l4.ipv6Fragmented)
				{
					try
					{
						packet_sniffer_headers_handler::ParsedHeaders ph_2{};
						ph_2.linkType = packet_sniffer_headers_handler::LinkType::Raw;
						ph_2.l2HeaderLen = 0;
						ph_2.l3Offset = 0;
						ph_2.l3ProtoGuess = packet_sniffer_headers_handler::L3Proto::IPv6;

						auto l3l4_2 = ParseL3L4(ph_2, full.data(), full.size());

						if (l3l4_2.tcp && l3l4_2.ipv6)
						{
							const uint8_t* payload = full.data() + l3l4_2.payloadOffset;
							size_t plen = (full.size() > l3l4_2.payloadOffset) ? (full.size() - l3l4_2.payloadOffset) : 0;
							bool clientToServerGuess = (l3l4_2.tcp->srcPort > l3l4_2.tcp->dstPort);
							m_tcpReassembly.HandleSegment(meta, *l3l4_2.ipv6, *l3l4_2.tcp, payload, plen, clientToServerGuess);
						}
					}
					catch (const std::exception& ex)
					{
						throw std::runtime_error(std::string("error re-parsing reassembled IPv6: ") + std::string(ex.what()));
					}
				}
				// --- !!! TCP (IPv6) reassembly (fragmented packets) ---
			}
		}
		// --- !!! IP reassembly ---

		// --- TCP reassembly (non-fragmented packets) ---
		if (l3l4.tcp && !l3l4.ipv4Fragmented && !l3l4.ipv6Fragmented)
		{
			const uint8_t* payload = pkt + l3l4.payloadOffset;

			// Compute protocol-declared payload length
			size_t tcpHdrLen = 0;
			if (l3l4.tcp->dataOffset >= 5)
			{
				tcpHdrLen = size_t(l3l4.tcp->dataOffset) * 4;
			}
			else
			{
				// Defensive: invalid header length -> no payload
				tcpHdrLen = 0;
			}

			size_t tcpPayloadLenProto = 0;

			if (l3l4.ipv4)
			{
				// IPv4: total length includes header
				uint16_t ipTotal = l3l4.ipv4->totalLength;
				uint8_t ihlUnits = (l3l4.ipv4->versionIhl & 0x0F);
				size_t ipHdrLen = size_t(ihlUnits) * 4;

				if (ipTotal >= ipHdrLen && ipHdrLen >= 20)
				{
					size_t l4PayloadLen = size_t(ipTotal) - ipHdrLen; // TCP header + TCP payload
					if (l4PayloadLen >= tcpHdrLen)
					{
						tcpPayloadLenProto = l4PayloadLen - tcpHdrLen;
					}
				}
			}
			else if (l3l4.ipv6)
			{
				// IPv6: payload length excludes base header (40 bytes)
				uint16_t ip6PayloadLen = l3l4.ipv6->payloadLen;
				if (ip6PayloadLen >= tcpHdrLen)
				{
					tcpPayloadLenProto = size_t(ip6PayloadLen) - tcpHdrLen;
				}
			}

			// Clamp by captured bytes to avoid reading beyond caplen
			size_t tcpPayloadLenCap = (meta.caplen > l3l4.payloadOffset) ? (meta.caplen - l3l4.payloadOffset) : 0;

			size_t plen = std::min<size_t>(tcpPayloadLenProto, tcpPayloadLenCap);

			// Initial guess: srcPort > dstPort usually means client->server
			// This guess will be overridden once SYN/SYN+ACK is seen
			bool clientToServerGuess = (l3l4.tcp->srcPort > l3l4.tcp->dstPort);

			if (l3l4.ipv4)
			{
				m_tcpReassembly.HandleSegment(meta, *l3l4.ipv4, *l3l4.tcp, payload, plen, clientToServerGuess);
			}
			else if (l3l4.ipv6)
			{
				m_tcpReassembly.HandleSegment(meta, *l3l4.ipv6, *l3l4.tcp, payload, plen, clientToServerGuess);
			}
		}
		// --- !!! TCP reassembly (non-fragmented packets) ---
	}
	catch (const std::exception& ex)
	{
		std::string strErr = std::string("  [Reassembly error: ") + std::string(ex.what()) + std::string("]\n");
		m_oss << strErr;

		auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
		auto levelFlags_Error_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error);
		if (levelFlags_Error_OLD.m_bIsNeedOutToFile)
		{
			auto levelFlags_Error_NEW = levelFlags_Error_OLD;
			if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info).m_bIsNeedOutToDisplay)
			{
				levelFlags_Error_NEW.m_bIsNeedOutToDisplay = false;
			}
			logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_NEW);
			logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);
			logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_OLD);
		}
	}

	// Clearing old contexts
	int64_t nowSec = meta.ts.tv_sec;
	m_ipReassembly.PurgeIdle(nowSec);
	m_tcpReassembly.PurgeIdle(nowSec);

	// --- !!!payload reassembly ---

	if (!info.empty())
	{
		m_oss << "----------------------------------------------------------------------------------------------------------------------" << std::endl;
	}
	else
	{
		m_oss << "----------------------------------------------------------------------------------------------------------" << std::endl;
	}

	auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
	logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Info, m_oss.str(), false);

	m_oss.str("");
	m_oss.clear();
}

// Save the full HTTP message
void packet_sniffer_packet_handler::PacketSnifferPacketHandler::SaveHttpMessage(const packet_sniffer_tcp_reassembly::TcpStreamKey& key
	, bool dir
	, const std::vector<uint8_t>& buf
	, bool chunked
	, bool isResponse
	, const std::string& payload
	, const size_t headerEnd
	, const std::string& headersLower
)
{
	if (buf.empty())
	{
		return;
	}

	std::string filenameBase;
	{
		std::ostringstream base_oss;
		base_oss << FormatTimeStamp(m_PacketMeta) << "_"
			<< (isResponse ? "httpResponse_" : "httpRequest_")
			<< (key.isIPv6 ? packet_sniffer_headers_handler::Ip6ToStr(key.srcIp6.data()) : packet_sniffer_headers_handler::Ip4ToStr(key.srcIp4))
			<< "_"
			<< (key.isIPv6 ? packet_sniffer_headers_handler::Ip6ToStr(key.dstIp6.data()) : packet_sniffer_headers_handler::Ip4ToStr(key.dstIp4));
		filenameBase = SanitizeFileName(base_oss.str());
	}

	std::string server = "";
	if (dir)
	{
		server = (key.isIPv6 ? packet_sniffer_headers_handler::Ip6ToStr(key.dstIp6.data()) : packet_sniffer_headers_handler::Ip4ToStr(key.dstIp4));
	}
	else
	{
		server = (key.isIPv6 ? packet_sniffer_headers_handler::Ip6ToStr(key.srcIp6.data()) : packet_sniffer_headers_handler::Ip4ToStr(key.srcIp4));
	}

	auto dirPath = packet_sniffer_logger::PacketSnifferLogger::Instance().m_fileNameHelper.m_rootCacheDir / std::string("Saved_Http") / SanitizeFileName(server);
	dirPath.CreateDirectories();

	std::string filenameFull = (dirPath / (filenameBase + std::string("_FULL.txt"))).GetString();
	std::ofstream outFull(filenameFull, std::ios::binary);
	outFull.write(reinterpret_cast<const char*>(buf.data()), buf.size());
	outFull.close();

	m_oss << "  [Saved FULL HTTP " << (isResponse ? "Response from " : "Request to ") << server << " File=" << filenameFull << " len=" << buf.size() << "]\n";

	if (headerEnd != std::string::npos && buf.size() > headerEnd + 4)
	{
		bool bIsNeedSaveBody = true;
		bool bIsBodyTruncated = false;
		DecompressResult bodyDecompressed{};
		bodyDecompressed.data = std::vector<uint8_t>(buf.begin() + headerEnd + 4, buf.end());
		bodyDecompressed.complete = true;
		bodyDecompressed.status = packet_sniffer_packet_handler::DecompressStatus::Ok;
		bodyDecompressed.message = "ok";

		if (chunked)
		{
			auto decodeChunked = DecodeChunked(bodyDecompressed.data);
			if (decodeChunked.status == packet_sniffer_packet_handler::DecodeChunkedStatus::Ok)
			{
				bodyDecompressed.data.swap(decodeChunked.data);
				m_oss << "  [HTTP body decoded from chunked transfer encoding, length=" << bodyDecompressed.data.size() << "]\n";
			}
			else
			{
				bodyDecompressed.complete = false;
				bodyDecompressed.status = packet_sniffer_packet_handler::DecompressStatus::Error;
				bodyDecompressed.message.swap(decodeChunked.message);

				bIsNeedSaveBody = false;
				std::string strErr = std::string("  [HTTP body decoding error: DecodeChunked(): ") + bodyDecompressed.message + std::string("]\n");
				m_oss << strErr;

				auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
				auto levelFlags_Error_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error);
				if (levelFlags_Error_OLD.m_bIsNeedOutToFile)
				{
					auto levelFlags_Error_NEW = levelFlags_Error_OLD;
					if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info).m_bIsNeedOutToDisplay)
					{
						levelFlags_Error_NEW.m_bIsNeedOutToDisplay = false;
					}
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_NEW);
					logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);
					logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_OLD);
				}
			}
		}

		if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Ok)
		{
			size_t posCE = headersLower.find("content-encoding:");
			if (posCE != std::string::npos)
			{
				size_t end = headersLower.find("\r\n", posCE);
				std::string encHeader = headersLower.substr(posCE + 17, end - (posCE + 17));
				packet_sniffer_packet_handler::lTrim(encHeader);
				packet_sniffer_packet_handler::rTrim(encHeader);

				std::vector<std::string> encodings;

				std::istringstream iss(encHeader);
				std::string token;
				while (std::getline(iss, token, ','))
				{
					packet_sniffer_packet_handler::lTrim(token);
					packet_sniffer_packet_handler::rTrim(token);
					std::transform(token.begin(), token.end(), token.begin(),
						[](unsigned char c) { return static_cast<char>(std::tolower(c)); }
					);
					encodings.push_back(token);
				}

				if (!encodings.empty())
				{
					bool onlyKnown = std::all_of(encodings.begin(), encodings.end(), [](const std::string& e) {
						return (e == "gzip" || e == "deflate" || e == "br" || e == "identity");
					});

					if (onlyKnown)
					{
						try
						{
							for (auto it = encodings.rbegin(); it != encodings.rend(); ++it)
							{
								if (*it == "gzip")
								{
									bodyDecompressed = DecompressGzip(bodyDecompressed.data.data(), bodyDecompressed.data.size());
									if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Error)
									{
										throw std::runtime_error(std::string("DecompressGzip(): ") + bodyDecompressed.message);
									}
									else if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Partial)
									{
										bIsBodyTruncated = true;
									}
									m_oss << "  [HTTP body decompressed: gzip, length=" << bodyDecompressed.data.size() << "]\n";
								}
								else if (*it == "deflate")
								{
									bodyDecompressed = DecompressDeflate(bodyDecompressed.data.data(), bodyDecompressed.data.size());
									if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Error)
									{
										throw std::runtime_error(std::string("DecompressDeflate(): ") + bodyDecompressed.message);
									}
									else if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Partial)
									{
										bIsBodyTruncated = true;
									}
									m_oss << "  [HTTP body decompressed: deflate, length=" << bodyDecompressed.data.size() << "]\n";
								}
								else if (*it == "br")
								{
									bodyDecompressed = DecompressBrotli(bodyDecompressed.data.data(), bodyDecompressed.data.size());
									if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Error)
									{
										throw std::runtime_error(std::string("DecompressBrotli(): ") + bodyDecompressed.message);
									}
									else if (bodyDecompressed.status == packet_sniffer_packet_handler::DecompressStatus::Partial)
									{
										bIsBodyTruncated = true;
									}
									m_oss << "  [HTTP body decompressed: br, length=" << bodyDecompressed.data.size() << "]\n";
								}
								else if (*it == "identity")
								{
									// identity -> do nothing
									m_oss << "  [HTTP body decompressed: identity (do nothing), length=" << bodyDecompressed.data.size() << "]\n";
								}
							}
						}
						catch (const std::exception& ex)
						{
							bIsNeedSaveBody = false;
							std::string strErr = std::string("  [HTTP body decompression error: ") + std::string(ex.what()) + std::string("]\n");
							m_oss << strErr;

							auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
							auto levelFlags_Error_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error);
							if (levelFlags_Error_OLD.m_bIsNeedOutToFile)
							{
								auto levelFlags_Error_NEW = levelFlags_Error_OLD;
								if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info).m_bIsNeedOutToDisplay)
								{
									levelFlags_Error_NEW.m_bIsNeedOutToDisplay = false;
								}
								logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_NEW);
								logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);
								logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_OLD);
							}
						}
					}
					else
					{
						bIsNeedSaveBody = false;
						std::ostringstream ossErr;
						ossErr << "  [HTTP body decompression skipped: unsupported Content-Encoding: ";
						for (size_t i = 0; i < encodings.size(); ++i)
						{
							if (i > 0)
							{
								ossErr << ", ";
							}
							ossErr << encodings[i];
						}
						ossErr << "]\n";

						std::string strErr = ossErr.str();
						m_oss << strErr;

						auto& logger = packet_sniffer_logger::PacketSnifferLogger::Instance();
						auto levelFlags_Error_OLD = logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error);
						if (levelFlags_Error_OLD.m_bIsNeedOutToFile)
						{
							auto levelFlags_Error_NEW = levelFlags_Error_OLD;
							if (logger.GetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Info).m_bIsNeedOutToDisplay)
							{
								levelFlags_Error_NEW.m_bIsNeedOutToDisplay = false;
							}
							logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_NEW);
							logger.WriteLine(packet_sniffer_logger::PacketSnifferLogger::Level::Error, strErr);
							logger.SetLevelFlags(packet_sniffer_logger::PacketSnifferLogger::Level::Error, levelFlags_Error_OLD);
						}
					}
				}
			}

			if (bIsNeedSaveBody)
			{
				std::string mimeExt = ".txt";
				size_t posCT = headersLower.find("content-type:");
				if (posCT != std::string::npos)
				{
					size_t endCT = headersLower.find("\r\n", posCT);
					std::string ctHeader = headersLower.substr(posCT + 13, endCT - (posCT + 13));
					packet_sniffer_packet_handler::lTrim(ctHeader);
					packet_sniffer_packet_handler::rTrim(ctHeader);

					size_t semi = ctHeader.find(';');
					if (semi != std::string::npos) ctHeader = ctHeader.substr(0, semi);
					packet_sniffer_packet_handler::rTrim(ctHeader);

					if (ctHeader == "text/html") mimeExt = ".html";
					else if (ctHeader == "text/css") mimeExt = ".css";
					else if (ctHeader == "text/csv") mimeExt = ".csv";
					else if (ctHeader == "text/plain") mimeExt = ".txt";
					else if (ctHeader == "text/markdown") mimeExt = ".md";
					else if (ctHeader == "application/xhtml+xml") mimeExt = ".xhtml";
					else if (ctHeader == "application/javascript") mimeExt = ".js";
					else if (ctHeader == "application/json") mimeExt = ".json";
					else if (ctHeader == "application/ld+json") mimeExt = ".jsonld";
					else if (ctHeader == "application/xml" || ctHeader == "text/xml") mimeExt = ".xml";
					else if (ctHeader == "application/pdf") mimeExt = ".pdf";
					else if (ctHeader == "application/rtf") mimeExt = ".rtf";
					else if (ctHeader == "application/msword") mimeExt = ".doc";
					else if (ctHeader == "application/vnd.openxmlformats-officedocument.wordprocessingml.document") mimeExt = ".docx";
					else if (ctHeader == "application/vnd.ms-powerpoint") mimeExt = ".ppt";
					else if (ctHeader == "application/vnd.openxmlformats-officedocument.presentationml.presentation") mimeExt = ".pptx";
					else if (ctHeader == "application/vnd.ms-excel") mimeExt = ".xls";
					else if (ctHeader == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet") mimeExt = ".xlsx";
					else if (ctHeader == "image/svg+xml") mimeExt = ".svg";
					else if (ctHeader == "image/jpeg") mimeExt = ".jpg";
					else if (ctHeader == "image/png") mimeExt = ".png";
					else if (ctHeader == "image/apng") mimeExt = ".apng";
					else if (ctHeader == "image/bmp") mimeExt = ".bmp";
					else if (ctHeader == "image/gif") mimeExt = ".gif";
					else if (ctHeader == "image/tiff") mimeExt = ".tiff";
					else if (ctHeader == "image/avif") mimeExt = ".avif";
					else if (ctHeader == "image/vnd.microsoft.icon") mimeExt = ".ico";
					else if (ctHeader == "image/webp") mimeExt = ".webp";
					else if (ctHeader == "application/octet-stream") mimeExt = ".bin";
					else if (ctHeader == "audio/wav") mimeExt = ".wav";
					else if (ctHeader == "audio/mpeg") mimeExt = ".mp3";
					else if (ctHeader == "audio/ogg") mimeExt = ".ogg";
					else if (ctHeader == "audio/midi" || ctHeader == "audio/x-midi") mimeExt = ".midi";
					else if (ctHeader == "video/webm") mimeExt = ".webm";
					else if (ctHeader == "video/ogg") mimeExt = ".ogv";
					else if (ctHeader == "video/mp4") mimeExt = ".mp4";
					else if (ctHeader == "video/mpeg") mimeExt = ".mpeg";
					else if (ctHeader == "video/x-msvideo") mimeExt = ".avi";
					else if (ctHeader == "application/vnd.rar") mimeExt = ".rar";
					else if (ctHeader == "application/zip" || ctHeader == "application/x-zip-compressed") mimeExt = ".zip";
					else if (ctHeader == "application/gzip" || ctHeader == "application/x-gzip") mimeExt = ".gz";
					else if (ctHeader == "application/x-7z-compressed") mimeExt = ".7z";
					else if (ctHeader == "application/java-archive") mimeExt = ".jar";
					else if (ctHeader == "font/otf") mimeExt = ".otf";
					else if (ctHeader == "font/ttf") mimeExt = ".ttf";
					else if (ctHeader == "application/x-httpd-php") mimeExt = ".php";
					else mimeExt = ".dat";
				}

				std::string truncated = bIsBodyTruncated ? "_truncated" : "";

				std::string filenameBody = (dirPath / (filenameBase + std::string("_BODY") + truncated + mimeExt)).GetString();
				std::ofstream outBody(filenameBody, std::ios::binary);
				outBody.write(reinterpret_cast<const char*>(bodyDecompressed.data.data()), bodyDecompressed.data.size());
				outBody.close();

				m_oss << "  [Saved BODY" << (bIsBodyTruncated ? " (truncated)" : "") << " HTTP "
					<< (isResponse ? "Response from " : "Request to ") << server << " File=" << filenameBody << " len=" << bodyDecompressed.data.size() << "]\n";
			}
		}
	}
}

// Checking the completion of a chunked response
bool packet_sniffer_packet_handler::PacketSnifferPacketHandler::IsChunkedComplete(const std::string& payload)
{
	size_t pos = 0;
	while (true)
	{
		size_t lineEnd = payload.find("\r\n", pos);
		if (lineEnd == std::string::npos)
		{
			return false;
		}
		std::string lenStr = payload.substr(pos, lineEnd - pos);
		size_t chunkLen = 0;
		try
		{
			chunkLen = static_cast<size_t>(std::stoul(lenStr, nullptr, 16));
		}
		catch (...)
		{
			return false;
		}
		pos = lineEnd + 2;
		if (chunkLen == 0)
		{
			// found the final chunk
			return true;
		}
		pos += chunkLen;
		if (pos + 2 > payload.size())
		{
			return false;
		}
		pos += 2; // CRLF after chunk
		if (pos >= payload.size())
		{
			return false;
		}
	}
}

// Helper for TcpReassembly event: onDataAvailable()
void packet_sniffer_packet_handler::PacketSnifferPacketHandler::TcpReassembly_OnDataAvailable(const packet_sniffer_tcp_reassembly::TcpStreamKey& key, bool dir, const uint8_t* data, size_t len)
{
	std::string chunk(reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + len);
	m_oss << "  [TCP reassembled data " << (dir ? "C->S" : "S->C") << " len=" << len << "]\n";
	if (m_PayloadOutputConfig.tcpPreviewLen > 0)
	{
		std::string preview = chunk.substr(0, std::min<size_t>(m_PayloadOutputConfig.tcpPreviewLen, chunk.size()));
		bool hasPrintable = false;
		for (char& c : preview)
		{
			if (std::isprint(static_cast<unsigned char>(c)))
			{
				hasPrintable = true;
			}
			else
			{
				c = '.';
			}
		}
		if (hasPrintable)
		{
			m_oss << "  [TCP chunk preview: " << preview << (chunk.size() > m_PayloadOutputConfig.tcpPreviewLen ? "..." : "") << "]\n";
		}
		else
		{
			// Hex-dump for binary TCP data
			std::ostringstream hexDump;
			hexDump << std::hex << std::setfill('0');
			size_t previewLen = std::min<size_t>(m_PayloadOutputConfig.tcpPreviewLen, chunk.size());
			for (size_t i = 0; i < previewLen; ++i)
			{
				hexDump << std::setw(2) << static_cast<unsigned>(static_cast<unsigned char>(chunk[i]));
				if (i != previewLen - 1)
				{
					hexDump << " ";
				}
			}
			m_oss << "  [TCP chunk preview: [binary data] HEX(" << hexDump.str() << (chunk.size() > m_PayloadOutputConfig.tcpPreviewLen ? " ..." : "") << ")]\n";
		}
	}

	if (m_PayloadOutputConfig.saveHttp)
	{
		// HTTP buffering
		auto keyDir = std::make_pair(key, dir);
		auto& buf = m_httpBuffers[keyDir];
		buf.insert(buf.end(), data, data + len);

		std::string payload(reinterpret_cast<const char*>(buf.data()), buf.size());
		size_t headerEnd = payload.find("\r\n\r\n");
		if (headerEnd != std::string::npos)
		{
			bool isResponse = packet_sniffer_headers_handler::LooksLikeHttpResponse(buf.data(), buf.size());
			if (!isResponse)
			{
				isResponse = !(packet_sniffer_headers_handler::LooksLikeHttpRequest(buf.data(), buf.size()));
			}
			size_t contentLength = 0;
			bool chunked = false;

			std::string headersLower = payload.substr(0, headerEnd);
			std::transform(headersLower.begin(), headersLower.end(), headersLower.begin(),
				[](unsigned char c) { return static_cast<char>(std::tolower(c)); }
			);

			size_t posCL = headersLower.find("content-length:");
			if (posCL != std::string::npos)
			{
				size_t end = headersLower.find("\r\n", posCL);
				std::string val = headersLower.substr(posCL + 15, end - (posCL + 15));
				packet_sniffer_packet_handler::lTrim(val);
				packet_sniffer_packet_handler::rTrim(val);
				try
				{
					contentLength = static_cast<size_t>(std::stoul(val));
				}
				catch (...)
				{
					contentLength = 0;
				}
			}
			size_t posTE = headersLower.find("transfer-encoding:");
			if (posTE != std::string::npos)
			{
				size_t end = headersLower.find("\r\n", posTE);
				std::string val = headersLower.substr(posTE + 18, end - (posTE + 18));
				packet_sniffer_packet_handler::lTrim(val);
				packet_sniffer_packet_handler::rTrim(val);
				if (val.find("chunked") != std::string::npos)
				{
					chunked = true;
				}
			}

			// Definition of the end
			if ((contentLength > 0 && buf.size() >= headerEnd + 4 + contentLength)
				|| (chunked && IsChunkedComplete(payload.substr(headerEnd + 4)))
				|| (!contentLength && !chunked && (m_ParsedL7.httpResponse || m_ParsedL7.httpRequest))
				)
			{
				SaveHttpMessage(key, dir, buf, chunked, isResponse, payload, headerEnd, headersLower);
				buf.clear();
				buf.shrink_to_fit();
			}
		}
	}
}
