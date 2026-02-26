#pragma once
#ifndef PACKET_SNIFFER_HEADERS_HANDLER_H
#define PACKET_SNIFFER_HEADERS_HANDLER_H

#include <iostream>
#include <cstdint>
#include <cstring>
#include <array>
#include <vector>
#include <string>
#include <optional>
#include <stdexcept>
#include <functional>
#include <sstream>
#include <iomanip>
#include <algorithm>

#include <pcap.h>

// L2/L2.5/L3/L4 parsing, plus L7 (DNS/DHCP/HTTP/TLS SNI) and Wi-Fi MAC details including Mgmt frames (Beacon/Probe) SSID/Channel
namespace packet_sniffer_headers_handler
{
	// --------------------- Utilities ---------------------

	inline uint16_t Be16(const uint8_t* p)
	{
		return static_cast<uint16_t>((p[0] << 8) | p[1]);
	}
	inline uint32_t Be32(const uint8_t* p)
	{
		return (static_cast<uint32_t>(p[0]) << 24) |
			   (static_cast<uint32_t>(p[1]) << 16) |
			   (static_cast<uint32_t>(p[2]) << 8)  |
			    static_cast<uint32_t>(p[3]);
	}
	inline uint64_t Be64(const uint8_t* p)
	{
		return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
			   (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
			   (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
			   (static_cast<uint64_t>(p[6]) << 8)  |  static_cast<uint64_t>(p[7]);
	}

	inline uint16_t Le16(const uint8_t* p)
	{
		return static_cast<uint16_t>(p[0] | (p[1] << 8));
	}
	inline uint32_t Le32(const uint8_t* p)
	{
		return static_cast<uint32_t>(p[0])        |
			  (static_cast<uint32_t>(p[1]) << 8)  |
			  (static_cast<uint32_t>(p[2]) << 16) |
			  (static_cast<uint32_t>(p[3]) << 24);
	}
	inline uint64_t Le64(const uint8_t* p)
	{
		return (static_cast<uint64_t>(p[0]))       | (static_cast<uint64_t>(p[1]) << 8)  |
			   (static_cast<uint64_t>(p[2]) << 16) | (static_cast<uint64_t>(p[3]) << 24) |
			   (static_cast<uint64_t>(p[4]) << 32) | (static_cast<uint64_t>(p[5]) << 40) |
			   (static_cast<uint64_t>(p[6]) << 48) | (static_cast<uint64_t>(p[7]) << 56);
	}

	inline std::string MacToStr(const uint8_t* m6)
	{
		std::ostringstream oss;
		for (int i = 0; i < 6; ++i)
		{
			if (i) oss << ":";
			oss << std::hex << std::setw(2) << std::setfill('0') << int(m6[i]);
		}
		return oss.str();
	}
	inline std::string Ip4ToStr(uint32_t ip)
	{
		std::ostringstream oss;
		oss << ((ip >> 24) & 0xFF) << "."
			<< ((ip >> 16) & 0xFF) << "."
			<< ((ip >> 8) & 0xFF) << "."
			<< (ip & 0xFF);
		return oss.str();
	}
	enum class Ip6Format : int
	{
		Full = 0,  // example: 2001:0db8:0000:0000:0000:0000:0000:0001
		Short      // example: 2001:db8::1
	};
	inline std::string Ip6ToStr(const uint8_t* ip, Ip6Format fmt = Ip6Format::Short)
	{
		uint16_t blocks[8];
		for (int i = 0; i < 8; i++)
		{
			blocks[i] = (ip[i * 2] << 8) | ip[i * 2 + 1];
		}

		if (fmt == Ip6Format::Full)
		{
			std::ostringstream oss;
			oss << std::hex << std::setfill('0');
			for (int i = 0; i < 8; i++)
			{
				oss << std::setw(4) << blocks[i];
				if (i != 7) oss << ":";
			}
			return oss.str();
		}
		else
		{
			int bestStart = -1, bestLen = 0;
			for (int i = 0; i < 8; )
			{
				if (blocks[i] == 0)
				{
					int j = i;
					while (j < 8 && blocks[j] == 0)
					{
						j++;
					}
					int len = j - i;
					if (len > bestLen)
					{
						bestStart = i;
						bestLen = len;
					}
					i = j;
				}
				else
				{
					i++;
				}
			}

			if (bestLen < 2)
			{
				bestStart = -1;
				bestLen = 0;
			}

			std::ostringstream oss;
			oss << std::hex << std::nouppercase;
			for (int i = 0; i < 8; )
			{
				if (i == bestStart)
				{
					oss << "::";
					i += bestLen;
					if (i >= 8) break;
				}
				else
				{
					oss << blocks[i];
					if (i != 7) oss << ":";
					i++;
				}
			}
			return oss.str();
		}
	}

	// --------------------- Link types & enums ---------------------

	enum class LinkType : int
	{
		Unknown = -1,       //
		Ethernet = 1,       // DLT_EN10MB
		LinuxCooked = 113,  // DLT_LINUX_SLL (v1)
		LinuxCooked2 = 276, // DLT_LINUX_SLL2
		Null = 0,           // DLT_NULL
		Loop = 108,         // DLT_LOOP
		Raw = 12,           // DLT_RAW
		PPP = 9,            // DLT_PPP
		PPPSerial = 50,     // DLT_PPP_SERIAL
		PPPEther = 51,      // DLT_PPP_ETHER (PPPoE)
		IEEE80211 = 105,    // DLT_IEEE802_11
		Radiotap = 127,     // DLT_IEEE802_11_RADIO
		AVS = 163,          // DLT_IEEE802_11_RADIO_AVS
		FDDI = 10,          // DLT_FDDI
		ATM_RFC1483 = 11,   // DLT_ATM_RFC1483
		MPLS = 219,         // DLT_MPLS
		DOCSIS = 143,       // DLT_DOCSIS (Cable Modem upstream/downstream frames)
		PFLOG = 117,        // DLT_PFLOG (OpenBSD/FreeBSD pflog interface)
		IPNET = 226         // DLT_IPNET (Solaris ipnet pseudo header)
	};
	inline const char* to_string(LinkType lt)
	{
		switch (lt)
		{
		case packet_sniffer_headers_handler::LinkType::Unknown:
			return "Unknown";
		case packet_sniffer_headers_handler::LinkType::Ethernet:
			return "Ethernet";
		case packet_sniffer_headers_handler::LinkType::LinuxCooked:
			return "LinuxCooked";
		case packet_sniffer_headers_handler::LinkType::LinuxCooked2:
			return "LinuxCooked2";
		case packet_sniffer_headers_handler::LinkType::Null:
			return "Null";
		case packet_sniffer_headers_handler::LinkType::Loop:
			return "Loop";
		case packet_sniffer_headers_handler::LinkType::Raw:
			return "Raw";
		case packet_sniffer_headers_handler::LinkType::PPP:
			return "PPP";
		case packet_sniffer_headers_handler::LinkType::PPPSerial:
			return "PPPSerial";
		case packet_sniffer_headers_handler::LinkType::PPPEther:
			return "PPPEther";
		case packet_sniffer_headers_handler::LinkType::IEEE80211:
			return "IEEE80211";
		case packet_sniffer_headers_handler::LinkType::Radiotap:
			return "Radiotap";
		case packet_sniffer_headers_handler::LinkType::AVS:
			return "AVS";
		case packet_sniffer_headers_handler::LinkType::FDDI:
			return "FDDI";
		case packet_sniffer_headers_handler::LinkType::ATM_RFC1483:
			return "ATM_RFC1483";
		case packet_sniffer_headers_handler::LinkType::MPLS:
			return "MPLS";
		case packet_sniffer_headers_handler::LinkType::DOCSIS:
			return "DOCSIS";
		case packet_sniffer_headers_handler::LinkType::PFLOG:
			return "PFLOG";
		case packet_sniffer_headers_handler::LinkType::IPNET:
			return "IPNET";
		default:
			// Note: default throws intentionally
			// If a new LinkType is added, its string mapping must also be added here
			throw std::runtime_error("packet_sniffer_headers_handler::to_string(LinkType): missing string mapping");
		}
	}

	enum class L3Proto : uint16_t
	{
		Unknown = 0,
		IPv4 = 0x0800,
		IPv6 = 0x86DD,
		ARP = 0x0806,
		RARP = 0x8035,
		VLAN = 0x8100,
		QinQ = 0x88A8,
		MPLS_UC = 0x8847,
		MPLS_MC = 0x8848,
		PPPoE_Discovery = 0x8863,
		PPPoE_Session = 0x8864
	};

	enum : uint16_t
	{
		EtherType_EAPOL = 0x888E
	};

	// --------------------- L2/L2.5 structs ---------------------

	struct EthernetHeader
	{
		std::array<uint8_t, 6> dst{};
		std::array<uint8_t, 6> src{};
		uint16_t etherType{ 0 };
	};
	struct VLANInfo
	{
		bool hasOuter{ false };
		bool hasInner{ false };
		uint16_t outerTCI{ 0 };
		uint16_t innerTCI{ 0 };
	};
	struct LinuxCookedHeader
	{
		uint16_t packetType{ 0 };
		uint16_t addrType{ 0 };
		uint16_t addrLen{ 0 };
		std::array<uint8_t, 8> addr{};
		uint16_t protocol{ 0 };
	};
	struct LinuxCooked2Header
	{
		uint16_t protocol{ 0 };
		uint8_t  packetType{ 0 };
		uint8_t  reserved{ 0 };
		uint16_t addrType{ 0 };
		uint16_t addrLen{ 0 };
		std::array<uint8_t, 8> addr{};
	};
	struct NullLoopHeader
	{
		uint32_t family{ 0 };
	};
	struct PPPHeader
	{
		uint16_t protocol{ 0 };
	};
	struct PPPoEHeader
	{
		uint8_t  verType{ 0 };
		uint8_t  code{ 0 };
		uint16_t sessionId{ 0 };
		uint16_t length{ 0 };
	};
	struct MPLSLabel
	{
		uint32_t label{ 0 };
		uint8_t  exp{ 0 };
		bool     bottom{ false };
		uint8_t  ttl{ 0 };
	};
	struct RadiotapHeader
	{
		uint8_t  version{ 0 };
		uint8_t  pad{ 0 };
		uint16_t len{ 0 };
	};
	struct AVSHeader
	{
		uint32_t len{ 0 };
	};
	struct FDDIHeader
	{
		uint8_t  frameControl{ 0 };
		uint8_t  dst[6]{};
		uint8_t  src[6]{};
	};
	struct ATM1483Header
	{
		bool hasLLC{ false };
		uint16_t etherType{ 0 };
	};

	struct EAPOLHeader
	{
		uint8_t  version{ 0 };
		uint8_t  type{ 0 };
		uint16_t length{ 0 };
	};

	// --------------------- DOCSIS/PFLOG/IPNET structs ------------

	struct DOCSISHeader
	{
		uint8_t dst{ 0 }; // simplified: DOCSIS MAC dst SID
		uint8_t src{ 0 }; // simplified: DOCSIS MAC src SID
		// Real DOCSIS has variable headers; here - only mark presence
	};

	struct PFLogHeader
	{
		uint8_t length{ 0 }; // header length
		uint8_t af{ 0 };     // address family
		uint8_t action{ 0 }; // pass/block
		uint8_t reason{ 0 }; // reason code
		char ifname[16]{};   // interface name
	};

	struct IPNetHeader
	{
		uint32_t ipnet_family{ 0 };
		uint32_t ipnet_ifindex{ 0 };
		uint32_t ipnet_flags{ 0 };
		uint32_t ipnet_hdrlen{ 0 };
	};

	// --------------------- Wi-Fi MAC details ---------------------

	// Wi-Fi info: SSID, Channel, etc.
	struct WiFiInfo
	{
		bool hasTimestamp{ false };
		uint64_t timestamp{ 0 };
		uint16_t beaconInterval{ 0 };
		uint16_t capability{ 0 };
		std::string subtypeName;
		std::string ssid;
		std::optional<uint8_t> channel;
		std::vector<uint8_t> supportedRates; // raw 802.11 rates (1/2 Mbps units, bit7 basic)
		std::string country;  // 3-char country string
		std::string info;
	};
	WiFiInfo ParseWiFiMgmtBeaconProbe(const uint8_t* body, size_t len);

	struct WiFiParsed
	{
		uint8_t type{ 0 };     // 0 Mgmt, 1 Ctrl, 2 Data
		uint8_t subtype{ 0 };
		bool toDS{ false };
		bool fromDS{ false };
		bool moreFrag{ false };
		bool retry{ false };
		bool pwrMgmt{ false };
		bool moreData{ false };
		bool protectedFrame{ false };
		bool order{ false };
		bool qos{ false };
		bool addr4present{ false };
		size_t macHeaderLen{ 24 };
		std::array<uint8_t, 6> addr1{}, addr2{}, addr3{}, addr4{};
		WiFiInfo info;
	};
	WiFiParsed ParseWiFiMacHeader(const uint8_t* data, size_t len);

	// --------------------- L3/L4 structs ---------------------

	struct IPv4Header
	{
		uint8_t  versionIhl{ 0 };
		uint8_t  tos{ 0 };
		uint16_t totalLength{ 0 };
		uint16_t identification{ 0 };
		uint16_t flagsFragOffset{ 0 };
		uint8_t  ttl{ 0 };
		uint8_t  protocol{ 0 }; // 6 TCP, 17 UDP, 1 ICMP, 47 GRE, 50 ESP, 51 AH, 132 SCTP
		uint16_t checksum{ 0 };
		uint32_t src{ 0 };
		uint32_t dst{ 0 };
	};
	struct IPv6Header
	{
		uint32_t verClassFlow{ 0 };
		uint16_t payloadLen{ 0 };
		uint8_t  nextHeader{ 0 }; // 6 TCP, 17 UDP, 58 ICMPv6, 47 GRE, 50 ESP, 51 AH, 132 SCTP
		uint8_t  hopLimit{ 0 };
		std::array<uint8_t, 16> src{};
		std::array<uint8_t, 16> dst{};
	};
	struct ARPHeader
	{
		uint16_t htype{ 0 };
		uint16_t ptype{ 0 };
		uint8_t  hlen{ 0 };
		uint8_t  plen{ 0 };
		uint16_t oper{ 0 };
		std::array<uint8_t, 6> sha{};
		uint32_t spa{ 0 };
		std::array<uint8_t, 6> tha{};
		uint32_t tpa{ 0 };
	};
	struct RARPHeader
	{
		uint16_t htype{ 0 };
		uint16_t ptype{ 0 };
		uint8_t  hlen{ 0 };
		uint8_t  plen{ 0 };
		uint16_t oper{ 0 };
		std::array<uint8_t, 6> sha{};
		uint32_t spa{ 0 };
		std::array<uint8_t, 6> tha{};
		uint32_t tpa{ 0 };
	};
	struct TCPHeader
	{
		uint16_t srcPort{ 0 };
		uint16_t dstPort{ 0 };
		uint32_t seq{ 0 };
		uint32_t ack{ 0 };
		uint8_t  dataOffset{ 0 };
		uint8_t  flags{ 0 };
		uint16_t window{ 0 };
		uint16_t checksum{ 0 };
		uint16_t urgent{ 0 };
	};
	struct UDPHeader
	{
		uint16_t srcPort{ 0 };
		uint16_t dstPort{ 0 };
		uint16_t length{ 0 };
		uint16_t checksum{ 0 };
	};
	struct ICMPv4Header
	{
		uint8_t  type{ 0 };
		uint8_t  code{ 0 };
		uint16_t checksum{ 0 };
		uint32_t rest{ 0 };
	};
	struct ICMPv6Header
	{
		uint8_t  type{ 0 };
		uint8_t  code{ 0 };
		uint16_t checksum{ 0 };
		uint32_t rest{ 0 };
	};

	// --------------------- SCTP ---------------------

	struct SCTPCommonHeader
	{
		uint16_t srcPort{ 0 };
		uint16_t dstPort{ 0 };
		uint32_t verificationTag{ 0 };
		uint32_t checksum{ 0 };
	};
	struct SCTPChunk
	{
		uint8_t  type{ 0 };   // 0 DATA, 1 INIT, 2 INIT-ACK, 3 SACK, 6 HEARTBEAT, etc.
		uint8_t  flags{ 0 };
		uint16_t length{ 0 };
		const uint8_t* value{ nullptr };
	};

	SCTPCommonHeader ParseSCTPCommon(const uint8_t* data, size_t len);
	std::vector<SCTPChunk> ParseSCTPChunks(const uint8_t* data, size_t len);

	// --------------------- GRE & IPSec ---------------------

	struct GREHeader
	{
		uint16_t flagsVersion{ 0 };
		uint16_t protocolType{ 0 };
		size_t   headerLen{ 4 };
	};
	GREHeader ParseGRE(const uint8_t* data, size_t len);
	struct AHHeader
	{
		uint8_t  nextHeader{ 0 };
		uint8_t  payloadLenUnits{ 0 };
		uint16_t reserved{ 0 };
		uint32_t spi{ 0 };
		uint32_t seq{ 0 };
		size_t   headerLen{ 0 };
	};
	AHHeader ParseAH(const uint8_t* data, size_t len);
	struct ESPHeader
	{
		uint32_t spi{ 0 };
		uint32_t seq{ 0 };
	};
	ESPHeader ParseESP(const uint8_t* data, size_t len);

	// --------------------- L7: DNS/DHCP/HTTP/TLS SNI ---------------------

	// DNS message, with simple question/answer parsing and label compression support
	struct DNSHeader
	{
		uint16_t id{ 0 };
		uint16_t flags{ 0 };
		uint16_t qdCount{ 0 };
		uint16_t anCount{ 0 };
		uint16_t nsCount{ 0 };
		uint16_t arCount{ 0 };
	};
	struct DNSQuestion
	{
		std::string qname;
		uint16_t    qtype{ 0 };
		uint16_t    qclass{ 0 };
	};
	struct DNSRR
	{
		std::string name;
		uint16_t    type{ 0 };
		uint16_t    rrclass{ 0 };
		uint32_t    ttl{ 0 };
		std::vector<uint8_t> rdata;
	};
	struct DNSMessage
	{
		DNSHeader header;
		std::vector<DNSQuestion> questions;
		std::vector<DNSRR>       answers;
		std::vector<DNSRR>       authorities;
		std::vector<DNSRR>       additionals;
	};

	DNSHeader ParseDNSHeader(const uint8_t* data, size_t len);

	// Parse DNS domain name with compression (RFC 1035)
	std::pair<std::string, size_t> ParseDNSName(const uint8_t* base, size_t totalLen, size_t offset, int depth = 0);

	size_t ParseDNSQuestionAt(const uint8_t* base, size_t totalLen, size_t offset, DNSQuestion& out);

	size_t ParseDNSRRAt(const uint8_t* base, size_t totalLen, size_t offset, DNSRR& rr);

	DNSMessage ParseDNSMessage(const uint8_t* data, size_t len);

	// DHCPv4 base + options (minimal TLV)
	struct DHCPv4Header
	{
		uint8_t  op{ 0 };
		uint8_t  htype{ 0 };
		uint8_t  hlen{ 0 };
		uint8_t  hops{ 0 };
		uint32_t xid{ 0 };
		uint16_t secs{ 0 };
		uint16_t flags{ 0 };
		uint32_t ciaddr{ 0 };
		uint32_t yiaddr{ 0 };
		uint32_t siaddr{ 0 };
		uint32_t giaddr{ 0 };
		std::array<uint8_t, 16> chaddr{};
		// sname(64), file(128) ignored here
	};
	// DHCPv6 base + options (TLV)
	struct DHCPv6Header
	{
		uint8_t  msgType{ 0 };
		uint32_t transactionId{ 0 }; // 24-bit value stored in lower bits
	};
	struct DHCPv4Option
	{
		uint8_t code{ 0 };
		std::vector<uint8_t> value;
	};
	struct DHCPv6Option
	{
		uint16_t code{ 0 };
		std::vector<uint8_t> value;
	};
	struct DHCPv4Message
	{
		DHCPv4Header header;
		std::vector<DHCPv4Option> options;
	};
	struct DHCPv6Message
	{
		DHCPv6Header header;
		std::vector<DHCPv6Option> options;
	};

	const char* GetDHCPv4HeaderOpName(uint8_t op);
	const char* GetDHCPv6HeaderMsgTypeName(uint8_t msgType);

	const char* GetDHCPv4MessageType53Values(uint8_t mt);

	const char* GetDHCPv4OptionCodeName(uint8_t code);
	const char* GetDHCPv6OptionCodeName(uint16_t code);
	const char* GetDHCPv6OptionCodeDesc(uint16_t code);

	DHCPv4Header ParseDHCPv4Header(const uint8_t* data, size_t len);
	DHCPv6Header ParseDHCPv6Header(const uint8_t* data, size_t len);

	DHCPv4Message ParseDHCPv4Message(const uint8_t* data, size_t len);
	DHCPv6Message ParseDHCPv6Message(const uint8_t* data, size_t len);

	// HTTP detection (simple heuristics)
	bool LooksLikeHttpRequest(const uint8_t* p, size_t n);
	// HTTP detection (simple heuristics)
	bool LooksLikeHttpResponse(const uint8_t* p, size_t n);

	// TLS ClientHello SNI (basic heuristic)
	struct TLSSNI
	{
		std::string serverName;
	};
	std::optional<TLSSNI> ParseTLSSNI_ClientHello(const uint8_t* data, size_t len);

	// DTLS ClientHello SNI (basic heuristic)
	std::optional<TLSSNI> ParseDTLSSNI_ClientHello(const uint8_t* data, size_t len);

	// --------------------- Aggregated parsed headers ---------------------

	struct ParsedHeaders
	{
		LinkType linkType{ LinkType::Unknown };
		size_t   l2HeaderLen{ 0 };
		size_t   l3Offset{ 0 };
		L3Proto  l3ProtoGuess{ L3Proto::Unknown };

		std::optional<EthernetHeader>     eth;
		std::optional<VLANInfo>           vlan;
		std::optional<LinuxCookedHeader>  sll;
		std::optional<LinuxCooked2Header> sll2;
		std::optional<NullLoopHeader>     nullLoop;
		std::optional<PPPHeader>          ppp;
		std::optional<PPPoEHeader>        pppoe;
		std::optional<RadiotapHeader>     radiotap;
		std::optional<AVSHeader>          avs;
		std::optional<FDDIHeader>         fddi;
		std::optional<ATM1483Header>      atm;
		std::vector<MPLSLabel>            mpls;

		// Wi-Fi MAC
		std::optional<WiFiParsed>         wifiMac;
		// EAPOL metadata
		std::optional<EAPOLHeader>        eapol;

		std::optional<DOCSISHeader>       docsis;
		std::optional<PFLogHeader>        pflog;
		std::optional<IPNetHeader>        ipnet;
	};

	WiFiInfo TryParseWifi(const ParsedHeaders& ph, const uint8_t* pkt, size_t pktLen);

	// --------------------- DLT mapping ---------------------

	inline LinkType ToLinkType(int dlt)
	{
		switch (dlt)
		{
		case DLT_EN10MB:               return LinkType::Ethernet;
		case DLT_LINUX_SLL:            return LinkType::LinuxCooked;
#ifdef DLT_LINUX_SLL2
		case DLT_LINUX_SLL2:           return LinkType::LinuxCooked2;
#endif
		case DLT_NULL:                 return LinkType::Null;
		case DLT_LOOP:                 return LinkType::Loop;
		case DLT_RAW:                  return LinkType::Raw;
		case DLT_PPP:                  return LinkType::PPP;
		case DLT_PPP_SERIAL:           return LinkType::PPPSerial;
		case DLT_PPP_ETHER:            return LinkType::PPPEther;
		case DLT_IEEE802_11:           return LinkType::IEEE80211;
		case DLT_IEEE802_11_RADIO:     return LinkType::Radiotap;
		case DLT_IEEE802_11_RADIO_AVS: return LinkType::AVS;
		case DLT_FDDI:                 return LinkType::FDDI;
		case DLT_ATM_RFC1483:          return LinkType::ATM_RFC1483;
		case DLT_MPLS:                 return LinkType::MPLS;
		case DLT_DOCSIS:               return LinkType::DOCSIS;
		case DLT_PFLOG:                return LinkType::PFLOG;
		case DLT_IPNET:                return LinkType::IPNET;
		default:                       return LinkType::Unknown;
		}
	}

	// --------------------- Link-layer parsing ---------------------

	ParsedHeaders ParseLinkLayer(const uint8_t* data, size_t len, LinkType lt);

	// --------------------- L3 parsing ---------------------

	IPv4Header ParseIPv4(const uint8_t* data, size_t len);

	IPv6Header ParseIPv6(const uint8_t* data, size_t len);

	ARPHeader ParseARP(const uint8_t* data, size_t len);

	RARPHeader ParseRARP(const uint8_t* data, size_t len);

	// --------------------- L4 parsing ---------------------

	TCPHeader ParseTCP(const uint8_t* data, size_t len);

	UDPHeader ParseUDP(const uint8_t* data, size_t len);

	ICMPv4Header ParseICMPv4(const uint8_t* data, size_t len);

	ICMPv6Header ParseICMPv6(const uint8_t* data, size_t len);

	// --------------------- L3/L4 dispatcher ---------------------

	struct ParsedL3L4
	{
		std::optional<IPv4Header> ipv4;
		std::optional<IPv6Header> ipv6;
		std::optional<ARPHeader>  arp;
		std::optional<RARPHeader> rarp;

		std::optional<TCPHeader>  tcp;
		std::optional<UDPHeader>  udp;
		std::optional<ICMPv4Header> icmp4;
		std::optional<ICMPv6Header> icmp6;
		std::optional<SCTPCommonHeader> sctp;
		std::vector<SCTPChunk>          sctpChunks;

		// GRE/IPSec metadata (optionally store)
		std::optional<GREHeader> gre;
		std::optional<AHHeader>  ah;
		std::optional<ESPHeader> esp;

		size_t l4Offset{ 0 };
		size_t payloadOffset{ 0 };

		bool ipv4Fragmented{ false };
		uint16_t fragOffset{ 0 };
		bool moreFragments{ false };
		bool ipv6Fragmented{ false };
		uint32_t ipv6FragId{ 0 };
	};

	ParsedL3L4 ParseL3L4(const ParsedHeaders& ph, const uint8_t* pkt, size_t pktLen);

	// --------------------- L7 dispatcher ---------------------

	struct ParsedL7
	{
		std::optional<DNSMessage>    dns;
		std::optional<DHCPv4Message> dhcp4;
		std::optional<DHCPv6Message> dhcp6;
		bool httpRequest{ false };
		bool httpResponse{ false };
		std::optional<TLSSNI> tlsSni;
		bool smtpBanner{ false };
		bool ftpBanner{ false };
		bool sshBanner{ false };
	};

	bool LooksLikeSmtpBanner(const uint8_t* p, size_t n, uint16_t srcPort, uint16_t dstPort);

	bool LooksLikeFtpBanner(const uint8_t* p, size_t n, uint16_t srcPort, uint16_t dstPort);

	bool LooksLikeSshBanner(const uint8_t* p, size_t n);

	ParsedL7 ParseL7(const ParsedL3L4& l3l4, const uint8_t* pkt, size_t pktLen);

	struct PacketMeta
	{
		timeval  ts{};
		uint32_t caplen{ 0 };
		uint32_t len{ 0 };
		LinkType linkType{ LinkType::Unknown };
	};
}

#endif // !PACKET_SNIFFER_HEADERS_HANDLER_H
