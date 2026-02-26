#include "packet_sniffer_headers_handler.h"

packet_sniffer_headers_handler::WiFiInfo packet_sniffer_headers_handler::ParseWiFiMgmtBeaconProbe(const uint8_t* body, size_t len)
{
	WiFiInfo info{};
	size_t pos = 0;

	// Beacon frame body: TSF(8) + BeaconInterval(2) + Capability(2) + tagged params
	if (len >= 12)
	{
		info.hasTimestamp = true;
		info.timestamp = Le64(body + 0);
		info.beaconInterval = Le16(body + 8);
		info.capability = Le16(body + 10);
		pos = 12;
	}

	// Tagged parameters: <tag:1><len:1><val:len>
	while (pos + 2 <= len)
	{
		uint8_t tag = body[pos];
		uint8_t tlen = body[pos + 1];
		pos += 2;
		if (pos + tlen > len)
		{
			break;
		}
		const uint8_t* val = body + pos;

		// SSID
		if (tag == 0)
		{
			if (tlen > 0)
			{
				info.ssid.assign(reinterpret_cast<const char*>(val), tlen);
			}
		}
		// DS Parameter Set - channel
		else if (tag == 3 && tlen >= 1)
		{
			info.channel = val[0];
		}
		// Supported Rates
		else if ((tag == 1 || tag == 50) && tlen > 0)
		{
			info.supportedRates.insert(info.supportedRates.end(), val, val + tlen);
		}
		// Country (3-char)
		else if (tag == 7 && tlen >= 3)
		{
			info.country = std::string(reinterpret_cast<const char*>(val), 3);
		}
		pos += tlen;
	}
	return info;
}

packet_sniffer_headers_handler::WiFiParsed packet_sniffer_headers_handler::ParseWiFiMacHeader(const uint8_t* data, size_t len)
{
	if (len < 10)
	{
		throw std::runtime_error("ParseWiFiMacHeader(): Truncated 802.11 header");
	}

	WiFiParsed w{};
	uint16_t fc = Le16(data + 0);
	w.type = (fc >> 2) & 0x3;
	w.subtype = (fc >> 4) & 0xF;
	w.toDS = (fc & 0x0100) != 0;
	w.fromDS = (fc & 0x0200) != 0;
	w.moreFrag = (fc & 0x0400) != 0;
	w.retry = (fc & 0x0800) != 0;
	w.pwrMgmt = (fc & 0x1000) != 0;
	w.moreData = (fc & 0x2000) != 0;
	w.protectedFrame = (fc & 0x4000) != 0;
	w.order = (fc & 0x8000) != 0;

	w.macHeaderLen = 24; // default assumption

	// Control
	if (w.type == 1)
	{
		// By subtypes:
		// CTS(12), ACK(13) - 10 bytes, addr1 only
		// RTS(11) - 16 bytes, addr1/addr2
		// PS-Poll(10), CF-End(14), CF-End+CF-Ack(15) - 16 bytes, addr1/addr2
		// BlockAckReq(8), BlockAck (9) - 16 bytes, addr1/addr2
		// Control Wrapper(7) - 24 bytes, addr1/addr2/addr3

		// CTS/ACK
		if (w.subtype == 12 || w.subtype == 13)
		{
			w.macHeaderLen = 10;
			if (len < w.macHeaderLen)
			{
				throw std::runtime_error("ParseWiFiMacHeader(): Truncated Control(CTS/ACK)");
			}
			std::memcpy(w.addr1.data(), data + 4, 6);
		}
		else
		{
			w.macHeaderLen = 16;
			if (len < w.macHeaderLen)
			{
				throw std::runtime_error("ParseWiFiMacHeader(): Truncated Control");
			}
			std::memcpy(w.addr1.data(), data + 4, 6);
			std::memcpy(w.addr2.data(), data + 10, 6);

			// Control Wrapper
			if (w.subtype == 7)
			{
				w.macHeaderLen = 24;
				if (len < w.macHeaderLen)
				{
					throw std::runtime_error("ParseWiFiMacHeader(): Truncated Control Wrapper");
				}
				std::memcpy(w.addr3.data(), data + 16, 6);
			}
		}
	}
	else
	{
		// Mgmt/Data: minimum 24 bytes required
		if (len < 24)
		{
			throw std::runtime_error("ParseWiFiMacHeader(): Truncated Mgmt/Data header");
		}
		std::memcpy(w.addr1.data(), data + 4, 6);
		std::memcpy(w.addr2.data(), data + 10, 6);
		std::memcpy(w.addr3.data(), data + 16, 6);
	}

	// WDS: Addr4 immediately follows the base 24 bytes
	if (w.toDS && w.fromDS)
	{
		size_t addr4Offset = w.macHeaderLen;
		if (len < addr4Offset + 6)
		{
			throw std::runtime_error("ParseWiFiMacHeader(): Truncated Addr4");
		}
		w.addr4present = true;
		std::memcpy(w.addr4.data(), data + addr4Offset, 6);
		w.macHeaderLen += 6;
	}

	// QoS Data: QoS Control field comes after Addr4 (if present) or after base header
	if (w.type == 2 && w.subtype >= 8)
	{
		size_t qosOffset = w.macHeaderLen;
		if (len < qosOffset + 2)
		{
			throw std::runtime_error("ParseWiFiMacHeader(): Truncated QoS header");
		}
		w.qos = true;
		w.macHeaderLen += 2;
	}

	return w;
}

packet_sniffer_headers_handler::SCTPCommonHeader packet_sniffer_headers_handler::ParseSCTPCommon(const uint8_t* data, size_t len)
{
	if (len < 12)
	{
		throw std::runtime_error("ParseSCTPCommon(): Truncated SCTP common header");
	}
	SCTPCommonHeader h{};
	h.srcPort = Be16(data + 0);
	h.dstPort = Be16(data + 2);
	h.verificationTag = Be32(data + 4);
	h.checksum = Be32(data + 8);
	return h;
}

std::vector<packet_sniffer_headers_handler::SCTPChunk> packet_sniffer_headers_handler::ParseSCTPChunks(const uint8_t* data, size_t len)
{
	std::vector<SCTPChunk> chunks;
	size_t pos = 0;
	while (pos + 4 <= len)
	{
		SCTPChunk c{};
		c.type = data[pos + 0];
		c.flags = data[pos + 1];
		c.length = Be16(data + pos + 2);
		if (c.length < 4 || pos + c.length > len)
		{
			break;
		}
		c.value = data + pos + 4;
		chunks.push_back(c);
		pos += ((c.length + 3) & ~size_t(3)); // 4-byte alignment
	}
	return chunks;
}

packet_sniffer_headers_handler::GREHeader packet_sniffer_headers_handler::ParseGRE(const uint8_t* data, size_t len)
{
	if (len < 4)
	{
		throw std::runtime_error("ParseGRE(): Truncated GRE header");
	}
	GREHeader h{};
	h.flagsVersion = Be16(data + 0);
	h.protocolType = Be16(data + 2);
	bool C = (h.flagsVersion & 0x8000) != 0;
	bool K = (h.flagsVersion & 0x2000) != 0;
	bool S = (h.flagsVersion & 0x1000) != 0;
	if (C) h.headerLen += 4;
	if (K) h.headerLen += 4;
	if (S) h.headerLen += 4;
	if (len < h.headerLen)
	{
		throw std::runtime_error("ParseGRE(): Truncated GRE optional");
	}
	return h;
}

packet_sniffer_headers_handler::AHHeader packet_sniffer_headers_handler::ParseAH(const uint8_t* data, size_t len)
{
	if (len < 12)
	{
		throw std::runtime_error("ParseAH(): Truncated AH header");
	}
	AHHeader h{};
	h.nextHeader = data[0];
	h.payloadLenUnits = data[1];
	h.reserved = Be16(data + 2);
	h.spi = Be32(data + 4);
	h.seq = Be32(data + 8);
	h.headerLen = (size_t(h.payloadLenUnits) + 2) * 4;
	if (len < h.headerLen)
	{
		throw std::runtime_error("ParseAH(): Truncated AH payload");
	}
	return h;
}

packet_sniffer_headers_handler::ESPHeader packet_sniffer_headers_handler::ParseESP(const uint8_t* data, size_t len)
{
	if (len < 8)
	{
		throw std::runtime_error("ParseESP(): Truncated ESP header");
	}
	ESPHeader h{};
	h.spi = Be32(data + 0);
	h.seq = Be32(data + 4);
	return h;
}

packet_sniffer_headers_handler::DNSHeader packet_sniffer_headers_handler::ParseDNSHeader(const uint8_t* data, size_t len)
{
	if (len < 12)
	{
		throw std::runtime_error("ParseDNSHeader(): Truncated DNS header");
	}
	DNSHeader h{};
	h.id = Be16(data + 0);
	h.flags = Be16(data + 2);
	h.qdCount = Be16(data + 4);
	h.anCount = Be16(data + 6);
	h.nsCount = Be16(data + 8);
	h.arCount = Be16(data + 10);
	return h;
}

// Parse DNS domain name with compression (RFC 1035)
std::pair<std::string, size_t> packet_sniffer_headers_handler::ParseDNSName(const uint8_t* base, size_t totalLen, size_t offset, int depth)
{
	if (depth > 40)
	{
		throw std::runtime_error("ParseDNSName(): too many jumps");
	}
	std::string name;
	size_t pos = offset;
	size_t jumped = 0;
	bool usedPointer = false;
	while (pos < totalLen)
	{
		uint8_t len = base[pos];
		if (len == 0)
		{
			if (!usedPointer)
			{
				jumped = pos + 1 - offset;
			}
			else
			{
				jumped = (jumped == 0 ? 1 : jumped);
			}
			if (name.empty())
			{
				name = ".";
			}
			return { name, usedPointer ? (offset + jumped) : (pos + 1) };
		}
		if ((len & 0xC0) == 0xC0)
		{
			if (pos + 1 >= totalLen)
			{
				throw std::runtime_error("ParseDNSName(): Truncated DNS pointer");
			}
			uint16_t ptr = ((len & 0x3F) << 8) | base[pos + 1];
			if (ptr >= totalLen)
			{
				throw std::runtime_error("ParseDNSName(): DNS pointer OOB");
			}
			if (!usedPointer)
			{
				jumped = pos + 2 - offset;
			}
			usedPointer = true;
			auto sub = ParseDNSName(base, totalLen, ptr, depth + 1);
			if (!name.empty() && name != ".")
			{
				name.push_back('.');
			}
			if (sub.first != ".")
			{
				name += sub.first;
			}
			return { name.empty() ? "." : name, offset + jumped };
		}
		else
		{
			if (pos + 1 + len > totalLen)
			{
				throw std::runtime_error("ParseDNSName(): Truncated DNS label");
			}
			if (!name.empty() && name != ".")
			{
				name.push_back('.');
			}
			name.append(reinterpret_cast<const char*>(base + pos + 1), len);
			pos += 1 + len;
		}
	}
	throw std::runtime_error("ParseDNSName(): DNS name beyond packet");
}

size_t packet_sniffer_headers_handler::ParseDNSQuestionAt(const uint8_t* base, size_t totalLen, size_t offset, DNSQuestion& out)
{
	auto nm = ParseDNSName(base, totalLen, offset);
	out.qname = nm.first;
	size_t pos = nm.second;
	if (pos + 4 > totalLen)
	{
		throw std::runtime_error("ParseDNSQuestionAt(): Truncated DNS question");
	}
	out.qtype = Be16(base + pos);
	out.qclass = Be16(base + pos + 2);
	return pos + 4;
}

size_t packet_sniffer_headers_handler::ParseDNSRRAt(const uint8_t* base, size_t totalLen, size_t offset, DNSRR& rr)
{
	auto nm = ParseDNSName(base, totalLen, offset);
	rr.name = nm.first;
	size_t pos = nm.second;
	if (pos + 10 > totalLen)
	{
		throw std::runtime_error("ParseDNSRRAt(): Truncated DNS RR");
	}
	rr.type = Be16(base + pos);
	rr.rrclass = Be16(base + pos + 2);
	rr.ttl = Be32(base + pos + 4);
	uint16_t rdlen = Be16(base + pos + 8);
	pos += 10;
	if (pos + rdlen > totalLen)
	{
		throw std::runtime_error("ParseDNSRRAt(): Truncated DNS rdata");
	}
	rr.rdata.assign(base + pos, base + pos + rdlen);
	return pos + rdlen;
}

packet_sniffer_headers_handler::DNSMessage packet_sniffer_headers_handler::ParseDNSMessage(const uint8_t* data, size_t len)
{
	DNSMessage msg{};
	msg.header = ParseDNSHeader(data, len);
	size_t pos = 12;
	for (uint16_t i = 0; i < msg.header.qdCount; ++i)
	{
		DNSQuestion q{};
		pos = ParseDNSQuestionAt(data, len, pos, q);
		msg.questions.push_back(std::move(q));
	}
	for (uint16_t i = 0; i < msg.header.anCount; ++i)
	{
		DNSRR rr{};
		pos = ParseDNSRRAt(data, len, pos, rr);
		msg.answers.push_back(std::move(rr));
	}
	for (uint16_t i = 0; i < msg.header.nsCount; ++i)
	{
		DNSRR rr{};
		pos = ParseDNSRRAt(data, len, pos, rr);
		msg.authorities.push_back(std::move(rr));
	}
	for (uint16_t i = 0; i < msg.header.arCount; ++i)
	{
		DNSRR rr{};
		pos = ParseDNSRRAt(data, len, pos, rr);
		msg.additionals.push_back(std::move(rr));
	}
	return msg;
}

const char* packet_sniffer_headers_handler::GetDHCPv4HeaderOpName(uint8_t op)
{
	switch (op)
	{
	case 1:  return "BOOTREQUEST";
	case 2:  return "BOOTREPLY";
	default: return "Unknown";
	}
}

const char* packet_sniffer_headers_handler::GetDHCPv6HeaderMsgTypeName(uint8_t msgType)
{
	switch (msgType)
	{
	case 1:  return "SOLICIT";
	case 2:  return "ADVERTISE";
	case 3:  return "REQUEST";
	case 4:  return "CONFIRM";
	case 5:  return "RENEW";
	case 6:  return "REBIND";
	case 7:  return "REPLY";
	case 8:  return "RELEASE";
	case 9:  return "DECLINE";
	case 10: return "RECONFIGURE";
	case 11: return "INFORMATION-REQUEST";
	case 12: return "RELAY-FORW";
	case 13: return "RELAY-REPL";
	case 14: return "LEASEQUERY";
	case 15: return "LEASEQUERY-REPLY";
	case 16: return "LEASEQUERY-DONE";
	case 17: return "LEASEQUERY-DATA";
	case 18: return "RECONFIGURE-REQUEST";
	case 19: return "RECONFIGURE-REPLY";
	case 20: return "DHCPV4-QUERY";
	case 21: return "DHCPV4-RESPONSE";
	case 22: return "ACTIVELEASEQUERY";
	case 23: return "STARTTLS";
	case 24: return "BNDUPD";
	case 25: return "BNDREPLY";
	case 26: return "POOLREQ";
	case 27: return "POOLRESP";
	case 28: return "UPDREQ";
	case 29: return "UPDREQALL";
	case 30: return "UPDDONE";
	case 31: return "CONNECT";
	case 32: return "CONNECTREPLY";
	case 33: return "DISCONNECT";
	case 34: return "STATE";
	case 35: return "CONTACT";
	case 36: return "ADDR-REG-INFORM";
	case 37: return "ADDR-REG-REPLY";
	default: return "Unknown";
	}
}

const char* packet_sniffer_headers_handler::GetDHCPv4MessageType53Values(uint8_t mt)
{
	switch (mt)
	{
	case 1:  return "DHCPDISCOVER";
	case 2:  return "DHCPOFFER";
	case 3:  return "DHCPREQUEST";
	case 4:  return "DHCPDECLINE";
	case 5:  return "DHCPACK";
	case 6:  return "DHCPNAK";
	case 7:  return "DHCPRELEASE";
	case 8:  return "DHCPINFORM";
	case 9:  return "DHCPFORCERENEW";
	case 10: return "DHCPLEASEQUERY";
	case 11: return "DHCPLEASEUNASSIGNED";
	case 12: return "DHCPLEASEUNKNOWN";
	case 13: return "DHCPLEASEACTIVE";
	case 14: return "DHCPBULKLEASEQUERY";
	case 15: return "DHCPLEASEQUERYDONE";
	case 16: return "DHCPACTIVELEASEQUERY";
	case 17: return "DHCPLEASEQUERYSTATUS";
	case 18: return "DHCPTLS";
	default: return "Unknown";
	}
}

const char* packet_sniffer_headers_handler::GetDHCPv4OptionCodeName(uint8_t code)
{
	switch (code)
	{
	case 0:  return "Pad";
	case 1:  return "Subnet mask";
	case 2:  return "Time offset";
	case 3:  return "Router";
	case 4:  return "Time server";
	case 5:  return "Name server";
	case 6:  return "Domain name server";
	case 7:  return "Log server";
	case 8:  return "Cookie server";
	case 9:  return "LPR Server";
	case 10: return "Impress server";
	case 11: return "Resource location server";
	case 12: return "Host name";
	case 13: return "Boot file size";
	case 14: return "Merit dump file";
	case 15: return "Domain name";
	case 16: return "Swap server";
	case 17: return "Root path";
	case 18: return "Extensions path";
	case 19: return "IP forwarding enable/disable";
	case 20: return "Non-local source routing enable/disable";
	case 21: return "Policy filter";
	case 22: return "Maximum datagram reassembly size";
	case 23: return "Default IP time-to-live";
	case 24: return "Path MTU aging timeout";
	case 25: return "Path MTU plateau table";
	case 26: return "Interface MTU";
	case 27: return "All subnets are local";
	case 28: return "Broadcast address";
	case 29: return "Perform mask discovery";
	case 30: return "Mask supplier";
	case 31: return "Perform router discovery";
	case 32: return "Router solicitation address";
	case 33: return "Static route";
	case 34: return "Trailer encapsulation option";
	case 35: return "ARP cache timeout";
	case 36: return "Ethernet encapsulation";
	case 37: return "TCP default TTL";
	case 38: return "TCP keepalive interval";
	case 39: return "TCP keepalive garbage";
	case 40: return "Network information service domain";
	case 41: return "Network information servers";
	case 42: return "Network Time Protocol (NTP) servers";
	case 43: return "Vendor-specific information";
	case 44: return "NetBIOS over TCP/IP name server";
	case 45: return "NetBIOS over TCP/IP datagram Distribution Server";
	case 46: return "NetBIOS over TCP/IP node type";
	case 47: return "NetBIOS over TCP/IP scope";
	case 48: return "X Window System font server";
	case 49: return "X Window System display manager";
	case 50: return "Requested IP address";
	case 51: return "IP address lease time";
	case 52: return "Option overload";
	case 53: return "DHCP message type";
	case 54: return "Server identifier";
	case 55: return "Parameter request list";
	case 56: return "Message";
	case 57: return "Maximum DHCP message size";
	case 58: return "Renewal (T1) time value";
	case 59: return "Rebinding (T2) time value";
	case 60: return "Vendor class identifier";
	case 61: return "Client identifier";
	case 62: return "NetWare/IP Domain";
	case 63: return "NetWare/IP Option";
	case 64: return "Network Information Service+ domain";
	case 65: return "Network Information Service+ servers";
	case 66: return "TFTP server name";
	case 67: return "Bootfile name";
	case 68: return "Mobile IP home agent";
	case 69: return "Simple Mail Transfer Protocol (SMTP) server";
	case 70: return "Post Office Protocol (POP3) server";
	case 71: return "Network News Transfer Protocol (NNTP) server";
	case 72: return "Default World Wide Web (WWW) server";
	case 73: return "Default Finger protocol server";
	case 74: return "Default Internet Relay Chat (IRC) server";
	case 75: return "StreetTalk server";
	case 76: return "StreetTalk Directory Assistance (STDA) server";
	case 77: return "User-Class";
	case 78: return "Directory Agent";
	case 79: return "Service Scope";
	case 80: return "Rapid Commit";
	case 81: return "Client FQDN";
	case 82: return "Relay Agent Information";
	case 83: return "Internet Storage Name Service (iSNS)";
	case 84: return "REMOVED/Unassigned";
	case 85: return "NDS Servers";
	case 86: return "NDS Tree Name";
	case 87: return "NDS Context";
	case 88: return "BCMCS Controller Domain Name list";
	case 89: return "BCMCS Controller IPv4 address option";
	case 90: return "Authentication";
	case 91: return "client-last-transaction-time option";
	case 92: return "associated-ip option";
	case 93: return "Client System Architecture";
	case 94: return "Client Network Device Interface (NDI)";
	case 95: return "Lightweight Directory Access Protocol (LDAP)";
	case 96: return "REMOVED/Unassigned";
	case 97: return "UUID/GUID-based Client Identifier";
	case 98: return "Open Group's User Authentication";
	case 99: return "GEOCONF_CIVIC";
	case 100: return "PCode";
	case 101: return "TCode";
	case 102: return "REMOVED/Unassigned";
	case 103: return "REMOVED/Unassigned";
	case 104: return "REMOVED/Unassigned";
	case 105: return "REMOVED/Unassigned";
	case 106: return "REMOVED/Unassigned";
	case 107: return "REMOVED/Unassigned";
	case 108: return "IPv6-Only Preferred";
	case 109: return "DHCPv4 over DHCPv6 Softwire Source Address Option";
	case 110: return "REMOVED/Unassigned";
	case 111: return "Unassigned";
	case 112: return "NetInfo Parent Server Address";
	case 113: return "NetInfo Parent Server Tag";
	case 114: return "DHCP Captive-Portal";
	case 115: return "REMOVED/Unassigned";
	case 116: return "DHCP Auto-Configuration";
	case 117: return "Name Service Search";
	case 118: return "Subnet Selection Option";
	case 119: return "DNS domain search list";
	case 120: return "SIP Servers DHCP Option";
	case 121: return "Classless Static Route Option";
	case 122: return "CableLabs Client Configuration (CCC)";
	case 123: return "GeoConf Option";
	case 124: return "Vendor-Identifying Vendor Class";
	case 125: return "Vendor-Identifying Vendor-Specific Information";
	case 126: return "Removed/Unassigned";
	case 127: return "Removed/Unassigned";
	case 255: return "End";
	default: return "Unknown";
	}
}

const char* packet_sniffer_headers_handler::GetDHCPv6OptionCodeName(uint16_t code)
{
	switch (code)
	{
	case 0: return "Reserved";
	case 1: return "OPTION_CLIENTID";
	case 2: return "OPTION_SERVERID";
	case 3: return "OPTION_IA_NA";
	case 4: return "OPTION_IA_TA";
	case 5: return "OPTION_IAADDR";
	case 6: return "OPTION_ORO";
	case 7: return "OPTION_PREFERENCE";
	case 8: return "OPTION_ELAPSED_TIME";
	case 9: return "OPTION_RELAY_MSG";
	case 10: return "Unassigned";
	case 11: return "OPTION_AUTH";
	case 12: return "OPTION_UNICAST";
	case 13: return "OPTION_STATUS_CODE";
	case 14: return "OPTION_RAPID_COMMIT";
	case 15: return "OPTION_USER_CLASS";
	case 16: return "OPTION_VENDOR_CLASS";
	case 17: return "OPTION_VENDOR_OPTS";
	case 18: return "OPTION_INTERFACE_ID";
	case 19: return "OPTION_RECONF_MSG";
	case 20: return "OPTION_RECONF_ACCEPT";
	case 21: return "OPTION_SIP_SERVER_D";
	case 22: return "OPTION_SIP_SERVER_A";
	case 23: return "OPTION_DNS_SERVERS";
	case 24: return "OPTION_DOMAIN_LIST";
	case 25: return "OPTION_IA_PD";
	case 26: return "OPTION_IAPREFIX";
	case 27: return "OPTION_NIS_SERVERS";
	case 28: return "OPTION_NISP_SERVERS";
	case 29: return "OPTION_NIS_DOMAIN_NAME";
	case 30: return "OPTION_NISP_DOMAIN_NAME";
	case 31: return "OPTION_SNTP_SERVERS";
	case 32: return "OPTION_INFORMATION_REFRESH_TIME";
	case 33: return "OPTION_BCMCS_SERVER_D";
	case 34: return "OPTION_BCMCS_SERVER_A";
	case 35: return "Unassigned";
	case 36: return "OPTION_GEOCONF_CIVIC";
	case 37: return "OPTION_REMOTE_ID";
	case 38: return "OPTION_SUBSCRIBER_ID";
	case 39: return "OPTION_CLIENT_FQDN";
	case 40: return "OPTION_PANA_AGENT";
	case 41: return "OPTION_NEW_POSIX_TIMEZONE";
	case 42: return "OPTION_NEW_TZDB_TIMEZONE";
	case 43: return "OPTION_ERO";
	case 44: return "OPTION_LQ_QUERY";
	case 45: return "OPTION_CLIENT_DATA";
	case 46: return "OPTION_CLT_TIME";
	case 47: return "OPTION_LQ_RELAY_DATA";
	case 48: return "OPTION_LQ_CLIENT_LINK";
	case 49: return "OPTION_MIP6_HNIDF";
	case 50: return "OPTION_MIP6_VDINF";
	case 51: return "OPTION_V6_LOST";
	case 52: return "OPTION_CAPWAP_AC_V6";
	case 53: return "OPTION_RELAY_ID";
	case 54: return "OPTION-IPv6_Address-MoS";
	case 55: return "OPTION-IPv6_FQDN-MoS";
	case 56: return "OPTION_NTP_SERVER";
	case 57: return "OPTION_V6_ACCESS_DOMAIN";
	case 58: return "OPTION_SIP_UA_CS_LIST";
	case 59: return "OPT_BOOTFILE_URL";
	case 60: return "OPT_BOOTFILE_PARAM";
	case 61: return "OPTION_CLIENT_ARCH_TYPE";
	case 62: return "OPTION_NII";
	case 63: return "OPTION_GEOLOCATION";
	case 64: return "OPTION_AFTR_NAME";
	case 65: return "OPTION_ERP_LOCAL_DOMAIN_NAME";
	case 66: return "OPTION_RSOO";
	case 67: return "OPTION_PD_EXCLUDE";
	case 68: return "OPTION_VSS";
	case 69: return "OPTION_MIP6_IDINF";
	case 70: return "OPTION_MIP6_UDINF";
	case 71: return "OPTION_MIP6_HNP";
	case 72: return "OPTION_MIP6_HAA";
	case 73: return "OPTION_MIP6_HAF";
	case 74: return "OPTION_RDNSS_SELECTION";
	case 75: return "OPTION_KRB_PRINCIPAL_NAME";
	case 76: return "OPTION_KRB_REALM_NAME";
	case 77: return "OPTION_KRB_DEFAULT_REALM_NAME";
	case 78: return "OPTION_KRB_KDC";
	case 79: return "OPTION_CLIENT_LINKLAYER_ADDR";
	case 80: return "OPTION_LINK_ADDRESS";
	case 81: return "OPTION_RADIUS";
	case 82: return "OPTION_SOL_MAX_RT";
	case 83: return "OPTION_INF_MAX_RT";
	case 84: return "OPTION_ADDRSEL";
	case 85: return "OPTION_ADDRSEL_TABLE";
	case 86: return "OPTION_V6_PCP_SERVER";
	case 87: return "OPTION_DHCPV4_MSG";
	case 88: return "OPTION_DHCP4_O_DHCP6_SERVER";
	case 89: return "OPTION_S46_RULE";
	case 90: return "OPTION_S46_BR";
	case 91: return "OPTION_S46_DMR";
	case 92: return "OPTION_S46_V4V6BIND";
	case 93: return "OPTION_S46_PORTPARAMS";
	case 94: return "OPTION_S46_CONT_MAPE";
	case 95: return "OPTION_S46_CONT_MAPT";
	case 96: return "OPTION_S46_CONT_LW";
	case 97: return "OPTION_4RD";
	case 98: return "OPTION_4RD_MAP_RULE";
	case 99: return "OPTION_4RD_NON_MAP_RULE";
	case 100: return "OPTION_LQ_BASE_TIME";
	case 101: return "OPTION_LQ_START_TIME";
	case 102: return "OPTION_LQ_END_TIME";
	case 103: return "DHCP Captive-Portal";
	case 104: return "OPTION_MPL_PARAMETERS";
	case 105: return "OPTION_ANI_ATT";
	case 106: return "OPTION_ANI_NETWORK_NAME";
	case 107: return "OPTION_ANI_AP_NAME";
	case 108: return "OPTION_ANI_AP_BSSID";
	case 109: return "OPTION_ANI_OPERATOR_ID";
	case 110: return "OPTION_ANI_OPERATOR_REALM";
	case 111: return "OPTION_S46_PRIORITY";
	case 112: return "OPTION_MUD_URL_V6";
	case 113: return "OPTION_V6_PREFIX64";
	case 114: return "OPTION_F_BINDING_STATUS";
	case 115: return "OPTION_F_CONNECT_FLAGS";
	case 116: return "OPTION_F_DNS_REMOVAL_INFO";
	case 117: return "OPTION_F_DNS_HOST_NAME";
	case 118: return "OPTION_F_DNS_ZONE_NAME";
	case 119: return "OPTION_F_DNS_FLAGS";
	case 120: return "OPTION_F_EXPIRATION_TIME";
	case 121: return "OPTION_F_MAX_UNACKED_BNDUPD";
	case 122: return "OPTION_F_MCLT";
	case 123: return "OPTION_F_PARTNER_LIFETIME";
	case 124: return "OPTION_F_PARTNER_LIFETIME_SENT";
	case 125: return "OPTION_F_PARTNER_DOWN_TIME";
	case 126: return "OPTION_F_PARTNER_RAW_CLT_TIME";
	case 127: return "OPTION_F_PROTOCOL_VERSION";
	case 128: return "OPTION_F_KEEPALIVE_TIME";
	case 129: return "OPTION_F_RECONFIGURE_DATA";
	case 130: return "OPTION_F_RELATIONSHIP_NAME";
	case 131: return "OPTION_F_SERVER_FLAGS";
	case 132: return "OPTION_F_SERVER_STATE";
	case 133: return "OPTION_F_START_TIME_OF_STATE";
	case 134: return "OPTION_F_STATE_EXPIRATION_TIME";
	case 135: return "OPTION_RELAY_PORT";
	case 136: return "OPTION_V6_SZTP_REDIRECT";
	case 137: return "OPTION_S46_BIND_IPV6_PREFIX";
	case 138: return "OPTION_IA_LL";
	case 139: return "OPTION_LLADDR";
	case 140: return "OPTION_SLAP_QUAD";
	case 141: return "OPTION_V6_DOTS_RI";
	case 142: return "OPTION_V6_DOTS_ADDRESS";
	case 143: return "OPTION-IPv6_Address-ANDSF";
	case 144: return "OPTION_V6_DNR";
	case 145: return "OPTION_REGISTERED_DOMAIN";
	case 146: return "OPTION_FORWARD_DIST_MANAGER";
	case 147: return "OPTION_REVERSE_DIST_MANAGER";
	case 148: return "OPTION_ADDR_REG_ENABLE";
	case 149: return "OPTION_IA_SRV6_LOCATOR";
	case 150: return "OPTION_IALOCATOR";
	default: return "Unknown";
	}
}

const char* packet_sniffer_headers_handler::GetDHCPv6OptionCodeDesc(uint16_t code)
{
	switch (code)
	{
	case 0: return "Not used.";
	case 1: return "Client Identifier option containing the client's DUID.";
	case 2: return "Server Identifier option containing the server's DUID.";
	case 3: return "Identity Association for Non-temporary Addresses (IA_NA) container.";
	case 4: return "Identity Association for Temporary Addresses (IA_TA); obsolete.";
	case 5: return "IA Address option: an IPv6 address with lifetimes for an IA.";
	case 6: return "Option Request Option: list of option codes the client requests.";
	case 7: return "Server preference value used by clients to choose a server.";
	case 8: return "Elapsed time since client started current DHCP transaction (hundredths of seconds).";
	case 9: return "Relay Message option: encapsulated DHCP message carried by a relay.";
	case 10: return "Unassigned option code.";
	case 11: return "Authentication option for message origin and integrity.";
	case 12: return "Server Unicast option: address to which client may unicast messages; obsolete.";
	case 13: return "Status Code option: 2-byte status code plus text message.";
	case 14: return "Rapid Commit option enabling two-message exchange.";
	case 15: return "User Class option for client classification.";
	case 16: return "Vendor Class option identifying vendor-specific class.";
	case 17: return "Vendor-specific options container.";
	case 18: return "Interface-Id option used by relays to identify client interface.";
	case 19: return "Reconfigure Message option used in Reconfigure messages.";
	case 20: return "Reconfigure Accept option acknowledging reconfigure.";
	case 21: return "SIP Servers Domain option (DNS domain names for SIP servers).";
	case 22: return "SIP Servers Address option (IP addresses for SIP servers).";
	case 23: return "DNS Recursive Name Server option (list of IPv6 addresses).";
	case 24: return "Domain Search List option (list of domain names).";
	case 25: return "Identity Association for Prefix Delegation (IA_PD) container.";
	case 26: return "IA Prefix option: delegated prefix with lifetimes.";
	case 27: return "NIS Servers option (addresses of NIS servers).";
	case 28: return "NIS+ Servers option (addresses of NIS+ servers).";
	case 29: return "NIS Domain Name option.";
	case 30: return "NIS+ Domain Name option.";
	case 31: return "SNTP Servers option (addresses of time servers).";
	case 32: return "Information Refresh Time option for Information-request messages.";
	case 33: return "BCMCS Server Domain option (domain names for broadcast/multicast).";
	case 34: return "BCMCS Server Address option (addresses for broadcast/multicast).";
	case 35: return "Unassigned option code.";
	case 36: return "Geolocation Civic Address option (civic address data).";
	case 37: return "Remote ID option used for leasequery and relay identification.";
	case 38: return "Subscriber Identity option (e.g., for mobile subscribers).";
	case 39: return "Client FQDN option: client's fully qualified domain name and flags.";
	case 40: return "PANA Agent option (Proxy Authentication for Network Access).";
	case 41: return "POSIX timezone string option (new format).";
	case 42: return "TZDB timezone identifier option.";
	case 43: return "Emergency Relay Option (ERO) for emergency services.";
	case 44: return "Leasequery Query option (query parameters).";
	case 45: return "Client Data option used with Leasequery.";
	case 46: return "Client Time option used with Leasequery.";
	case 47: return "Leasequery Relay Data option.";
	case 48: return "Leasequery Client Link option.";
	case 49: return "Mobile IPv6 Home Network Identifier option (HNIDF).";
	case 50: return "Mobile IPv6 Vendor-specific ID info option (VDINF).";
	case 51: return "V6 LOST option (location of service tracking).";
	case 52: return "CAPWAP Access Controller IPv6 address option.";
	case 53: return "Relay Identifier option for leasequery and relay identification.";
	case 54: return "MoS IPv6 Address sub-option (Media Oriented Services).";
	case 55: return "MoS IPv6 FQDN sub-option (Media Oriented Services).";
	case 56: return "NTP Server option (addresses or FQDNs of NTP servers).";
	case 57: return "IPv6 Access Domain option (access domain identifier).";
	case 58: return "SIP UA Configuration Server List option.";
	case 59: return "Bootfile URL option (URL for network boot).";
	case 60: return "Bootfile Parameters option (boot parameters).";
	case 61: return "Client Architecture Type option (UEFI/BIOS architecture).";
	case 62: return "Network Interface Identifier option.";
	case 63: return "Geolocation option (latitude/longitude or other formats).";
	case 64: return "AFTR Name option (for DS-Lite AFTR).";
	case 65: return "ERP Local Domain Name option (for ERP).";
	case 66: return "Relay-Supplied Options Option (RSOO) container.";
	case 67: return "Prefix Delegation Exclude option (exclude subprefixes).";
	case 68: return "VSS (Virtual Subscriber Service) option.";
	case 69: return "Mobile IPv6 Identifier Info option (IDINF).";
	case 70: return "Mobile IPv6 User-Data Info option (UDINF).";
	case 71: return "Mobile IPv6 Home Network Prefix option (HNP).";
	case 72: return "Mobile IPv6 Home Agent Address option (HAA).";
	case 73: return "Mobile IPv6 Home Agent Flags option (HAF).";
	case 74: return "RDNSS Selection option (recursive DNS server selection).";
	case 75: return "Kerberos Principal Name option.";
	case 76: return "Kerberos Realm Name option.";
	case 77: return "Kerberos Default Realm Name option.";
	case 78: return "Kerberos KDC (Key Distribution Center) addresses option.";
	case 79: return "Client Link-Layer Address option.";
	case 80: return "Link Address option used by relays.";
	case 81: return "RADIUS option carrying RADIUS attributes in DHCPv6.";
	case 82: return "Solicit Maximum Retransmission Time option (required for Solicit).";
	case 83: return "Information-request Maximum Retransmission Time option (required for Information-request).";
	case 84: return "Address Selection option (address selection policy).";
	case 85: return "Address Selection Table option (detailed policy table).";
	case 86: return "PCP Server option (IPv6 Port Control Protocol server info).";
	case 87: return "DHCPv4 Message option (carry DHCPv4 message over DHCPv6).";
	case 88: return "DHCPv4-over-DHCPv6 Server option.";
	case 89: return "S46 Rule option (mapping rules for 4/6 mechanisms).";
	case 90: return "S46 Border Relay option.";
	case 91: return "S46 DMR option (data mapping rule).";
	case 92: return "S46 v4/v6 Binding option.";
	case 93: return "S46 Port Parameters option.";
	case 94: return "S46 MAP-E Container option.";
	case 95: return "S46 MAP-T Container option.";
	case 96: return "S46 Lightweight 4over6 Container option.";
	case 97: return "4rd option (4rd configuration parameters).";
	case 98: return "4rd Map Rule option.";
	case 99: return "4rd Non-Map Rule option.";
	case 100: return "Leasequery Base Time option.";
	case 101: return "Leasequery Start Time option.";
	case 102: return "Leasequery End Time option.";
	case 103: return "DHCP Captive-Portal option (captive portal information).";
	case 104: return "MPL Parameters option (Multicast Protocol for Low-power).";
	case 105: return "ANI Attribute option (Access Network Information attributes).";
	case 106: return "ANI Network Name option (network name).";
	case 107: return "ANI Access Point Name option.";
	case 108: return "ANI AP BSSID option (BSSID of access point).";
	case 109: return "ANI Operator ID option.";
	case 110: return "ANI Operator Realm option.";
	case 111: return "S46 Priority option (priority for S46 mechanisms).";
	case 112: return "MUD URL for IPv6 option (Manufacturer Usage Description URL).";
	case 113: return "IPv6 Prefix64 option (prefix64 configuration).";
	case 114: return "F Binding Status option (binding status for federation).";
	case 115: return "F Connect Flags option (flags for federation connection).";
	case 116: return "F DNS Removal Info option (DNS removal metadata).";
	case 117: return "F DNS Host Name option (host name for federation).";
	case 118: return "F DNS Zone Name option (zone name for federation).";
	case 119: return "F DNS Flags option (DNS-related flags).";
	case 120: return "F Expiration Time option (expiration timestamp).";
	case 121: return "F Max Unacked BNDUPD option (max unacknowledged updates).";
	case 122: return "F MCLT option (maximum client lease time).";
	case 123: return "F Partner Lifetime option (partner lifetime value).";
	case 124: return "F Partner Lifetime Sent option (sent partner lifetime).";
	case 125: return "F Partner Down Time option (partner down time).";
	case 126: return "F Partner Raw CLT Time option (raw client lease time).";
	case 127: return "F Protocol Version option (protocol version indicator).";
	case 128: return "F Keepalive Time option (keepalive interval).";
	case 129: return "F Reconfigure Data option (reconfigure payload).";
	case 130: return "F Relationship Name option (name of federation relationship).";
	case 131: return "F Server Flags option (server-side flags).";
	case 132: return "F Server State option (server state information).";
	case 133: return "F Start Time Of State option (state start timestamp).";
	case 134: return "F State Expiration Time option (state expiry timestamp).";
	case 135: return "Relay Port option (UDP port used by relay).";
	case 136: return "v6 SZTP Redirect option (Secure Zero Touch Provisioning redirect).";
	case 137: return "S46 Bind IPv6 Prefix option (prefix binding for S46).";
	case 138: return "Identity Association for Link-Local addresses (IA_LL).";
	case 139: return "Link-Layer Address option (link-local address info).";
	case 140: return "SLAP Quad option (SLAP service parameters).";
	case 141: return "DoT/DoTS Resolver Information option (resolver info).";
	case 142: return "DoT/DoTS Address option (addresses for DNS-over-TLS/DoT).";
	case 143: return "ANDSF IPv6 Address option (ANDSF related address).";
	case 144: return "V6 DNR option (DNS Registration related option).";
	case 145: return "Registered Domain option (registered domain name for homenet).";
	case 146: return "Forward Distribution Manager option (homenet DOI forward manager).";
	case 147: return "Reverse Distribution Manager option (homenet DOI reverse manager).";
	case 148: return "Address Registration Enable option (enable address registration).";
	case 149: return "IA SRv6 Locator (temporary registration for SRv6 locator distribution).";
	case 150: return "IA Locator (temporary registration for locator distribution).";
	default: return "Unknown";
	}
}

packet_sniffer_headers_handler::DHCPv4Header packet_sniffer_headers_handler::ParseDHCPv4Header(const uint8_t* data, size_t len)
{
	if (len < 236)
	{
		throw std::runtime_error("ParseDHCPv4Header(): Truncated DHCPv4 (BOOTP base)");
	}
	DHCPv4Header h{};
	h.op = data[0];
	h.htype = data[1];
	h.hlen = data[2];
	h.hops = data[3];
	h.xid = Be32(data + 4);
	h.secs = Be16(data + 8);
	h.flags = Be16(data + 10);
	h.ciaddr = Be32(data + 12);
	h.yiaddr = Be32(data + 16);
	h.siaddr = Be32(data + 20);
	h.giaddr = Be32(data + 24);
	std::memset(h.chaddr.data(), 0, 16);
	std::memcpy(h.chaddr.data(), data + 28, std::min<size_t>(h.hlen, 16));
	// Cookie at 236..239: 63 82 53 63
	return h;
}

packet_sniffer_headers_handler::DHCPv6Header packet_sniffer_headers_handler::ParseDHCPv6Header(const uint8_t* data, size_t len)
{
	if (len < 4)
	{
		throw std::runtime_error("ParseDHCPv6Header(): Truncated DHCPv6 header");
	}
	DHCPv6Header h{};
	h.msgType = data[0];
	h.transactionId = (static_cast<uint32_t>(data[1]) << 16) | (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
	return h;
}

packet_sniffer_headers_handler::DHCPv4Message packet_sniffer_headers_handler::ParseDHCPv4Message(const uint8_t* data, size_t len)
{
	DHCPv4Message m{};
	m.header = ParseDHCPv4Header(data, len);
	if (len < 240)
	{
		return m;
	}
	if (!(data[236] == 0x63 && data[237] == 0x82 && data[238] == 0x53 && data[239] == 0x63))
	{
		return m;
	}
	size_t pos = 240;
	while (pos < len)
	{
		uint8_t code = data[pos++];
		if (code == 0xFF)
		{
			break;      // End
		}
		if (code == 0x00)
		{
			continue;   // Pad
		}
		if (pos >= len)
		{
			break;
		}
		uint8_t optLen = data[pos++];
		if (pos + optLen > len)
		{
			break;
		}
		DHCPv4Option opt{};
		opt.code = code;
		opt.value.assign(data + pos, data + pos + optLen);
		m.options.push_back(std::move(opt));
		pos += optLen;
	}
	return m;
}

packet_sniffer_headers_handler::DHCPv6Message packet_sniffer_headers_handler::ParseDHCPv6Message(const uint8_t* data, size_t len)
{
	DHCPv6Message m{};
	m.header = ParseDHCPv6Header(data, len);
	size_t pos = 4;
	while (pos + 4 <= len)
	{
		uint16_t code = Be16(data + pos);
		uint16_t optLen = Be16(data + pos + 2);
		pos += 4;
		if (pos + optLen > len)
		{
			throw std::runtime_error("ParseDHCPv6Message(): Truncated option");
		}
		DHCPv6Option opt{};
		opt.code = code;
		opt.value.assign(data + pos, data + pos + optLen);
		m.options.push_back(std::move(opt));
		pos += optLen;
	}
	return m;
}

// HTTP detection (simple heuristics)
bool packet_sniffer_headers_handler::LooksLikeHttpRequest(const uint8_t* p, size_t n)
{
	const char* methods[] = { "GET ","POST ","PUT ","DELETE ","HEAD ","OPTIONS ","PATCH " };
	for (auto m : methods)
	{
		size_t ml = std::strlen(m);
		if (n >= ml && std::memcmp(p, m, ml) == 0)
		{
			return true;
		}
	}
	return false;
}

// HTTP detection (simple heuristics)
bool packet_sniffer_headers_handler::LooksLikeHttpResponse(const uint8_t* p, size_t n)
{
	const char* sig = "HTTP/";
	return (n >= 5 && std::memcmp(p, sig, 5) == 0);
}

std::optional<packet_sniffer_headers_handler::TLSSNI> packet_sniffer_headers_handler::ParseTLSSNI_ClientHello(const uint8_t* data, size_t len)
{
	// TLS Handshake record
	if (len < 5 || data[0] != 22 || data[1] != 3)
	{
		return std::nullopt;
	}
	uint16_t recLen = (static_cast<uint16_t>(data[3]) << 8) | data[4];
	size_t recordEnd = 5 + recLen;
	if (recordEnd > len)
	{
		return std::nullopt;
	}
	size_t pos = 5;
	if (pos + 4 > recordEnd)
	{
		return std::nullopt;
	}
	if (data[pos] != 1)
	{
		return std::nullopt; // ClientHello
	}
	uint32_t hsLen = ((static_cast<uint32_t>(data[pos + 1]) << 16) |
		              (static_cast<uint32_t>(data[pos + 2]) << 8)  |
		               static_cast<uint32_t>(data[pos + 3]));
	pos += 4;
	if (pos + hsLen > recordEnd)
	{
		return std::nullopt;
	}

	size_t p = pos + 2 + 32; // version + random
	if (p + 1 > recordEnd)
	{
		return std::nullopt;
	}
	uint8_t sidLen = data[p];
	p += 1 + sidLen;
	if (p + 2 > recordEnd)
	{
		return std::nullopt;
	}
	uint16_t csLen = Be16(data + p);
	p += 2 + csLen;
	if (p + 1 > recordEnd)
	{
		return std::nullopt;
	}
	uint8_t compLen = data[p];
	p += 1 + compLen;
	if (p + 2 > recordEnd)
	{
		return std::nullopt;
	}
	uint16_t extLen = Be16(data + p);
	p += 2;
	if (p + extLen > recordEnd)
	{
		return std::nullopt;
	}

	size_t extPos = p;
	while (extPos + 4 <= p + extLen)
	{
		uint16_t etype = Be16(data + extPos);
		uint16_t elen = Be16(data + extPos + 2);
		extPos += 4;
		if (extPos + elen > p + extLen)
		{
			break;
		}
		if (etype == 0)
		{
			if (elen < 5)
			{
				break;
			}
			uint16_t listLen = Be16(data + extPos);
			size_t snPos = extPos + 2;
			if (snPos + listLen > extPos + elen)
			{
				break;
			}
			if (snPos + 3 > p + extLen)
			{
				break;
			}
			uint8_t nameType = data[snPos];
			if (nameType != 0)
			{
				break;
			}
			uint16_t nameLen = Be16(data + snPos + 1);
			size_t nameStart = snPos + 3;
			if (nameStart + nameLen > extPos + elen)
			{
				break;
			}
			TLSSNI sni{};
			sni.serverName.assign(reinterpret_cast<const char*>(data + nameStart), nameLen);
			return sni;
		}
		extPos += elen;
	}
	return std::nullopt;
}

// DTLS ClientHello SNI (basic heuristic)
std::optional<packet_sniffer_headers_handler::TLSSNI> packet_sniffer_headers_handler::ParseDTLSSNI_ClientHello(const uint8_t* data, size_t len)
{
	// DTLS record header: ContentType (22), Version (0xFEFF or 0xFEFD), Epoch, Sequence, Length
	// Minimal heuristic: check ContentType=22 and version major=0xFE
	if (len < 13 || data[0] != 22 || data[1] != 0xFE)
	{
		return std::nullopt;
	}
	// DTLS has longer header; payload starts after 13 bytes (epoch(2)+seq(6)+len(2) beyond first 3)
	// For simplicity, detect ClientHello by scanning for HandshakeType(1) at plausible offset
	// This is intentionally minimal for demo robustness
	size_t recordHeaderLen = 13;
	if (len <= recordHeaderLen) return std::nullopt;
	const uint8_t* p = data + recordHeaderLen;
	size_t n = len - recordHeaderLen;

	// DTLS Handshake: type(1)=ClientHello(1), length(3), message_seq(2), fragment_offset(3), fragment_length(3)...
	if (n < 1 || p[0] != 1)
	{
		return std::nullopt;
	}
	// Note: This is a demo shortcut and will fail for fragmented ClientHello
	uint8_t fake[5] = { 22, 3, 3, 0, 0 }; // 03 03 for compatibility; len filled below
	uint16_t recLen = static_cast<uint16_t>(n);
	fake[3] = static_cast<uint8_t>(recLen >> 8);
	fake[4] = static_cast<uint8_t>(recLen & 0xFF);
	return ParseTLSSNI_ClientHello(p - 5, n + 5);
}

packet_sniffer_headers_handler::WiFiInfo packet_sniffer_headers_handler::TryParseWifi(const ParsedHeaders& ph, const uint8_t* pkt, size_t pktLen)
{
	WiFiInfo info{};

	if (!ph.wifiMac)
	{
		return info;
	}
	const auto& w = *ph.wifiMac;

	// only Mgmt
	if (w.type == 0)
	{
		size_t bodyStart = ph.l2HeaderLen; // after MAC hdr
		if (pktLen >= bodyStart)
		{
			const uint8_t* body = pkt + bodyStart;
			size_t bodyLen = pktLen - bodyStart;
			try
			{
				switch (w.subtype)
				{
				case 8: // Beacon
				case 4: // Probe Request
				case 5: // Probe Response
				{
					info = ParseWiFiMgmtBeaconProbe(body, bodyLen);
					break;
				}
				case 0: // Association Request
				{
					if (bodyLen >= 4)
					{
						info.capability = Le16(body + 0);
						info.beaconInterval = Le16(body + 2); // Listen Interval
					}
					size_t pos = 4;
					while (pos + 2 <= bodyLen)
					{
						uint8_t tag = body[pos];
						uint8_t tlen = body[pos + 1];
						pos += 2;
						if (pos + tlen > bodyLen) break;
						const uint8_t* val = body + pos;
						if (tag == 0)
						{
							if (tlen > 0)
							{
								info.ssid.assign(reinterpret_cast<const char*>(val), tlen);
							}
						}
						else if ((tag == 1 || tag == 50) && tlen > 0)
						{
							info.supportedRates.insert(info.supportedRates.end(), val, val + tlen);
						}
						else if (tag == 3 && tlen >= 1)
						{
							info.channel = val[0];
						}
						pos += tlen;
					}
					break;
				}
				case 1: // Association Response
				{
					if (bodyLen >= 6)
					{
						info.capability = Le16(body + 0);
					}
					size_t pos = 6;
					while (pos + 2 <= bodyLen)
					{
						uint8_t tag = body[pos];
						uint8_t tlen = body[pos + 1];
						pos += 2;
						if (pos + tlen > bodyLen) break;
						const uint8_t* val = body + pos;
						if (tag == 0)
						{
							if (tlen > 0)
							{
								info.ssid.assign(reinterpret_cast<const char*>(val), tlen);
							}
						}
						else if ((tag == 1 || tag == 50) && tlen > 0)
						{
							info.supportedRates.insert(info.supportedRates.end(), val, val + tlen);
						}
						else if (tag == 3 && tlen >= 1)
						{
							info.channel = val[0];
						}
						pos += tlen;
					}
					break;
				}
				case 2: // Reassociation Request
				{
					if (bodyLen >= 10)
					{
						info.capability = Le16(body + 0);
						info.beaconInterval = Le16(body + 2); // Listen Interval
					}
					size_t pos = 10;
					while (pos + 2 <= bodyLen)
					{
						uint8_t tag = body[pos];
						uint8_t tlen = body[pos + 1];
						pos += 2;
						if (pos + tlen > bodyLen) break;
						const uint8_t* val = body + pos;
						if (tag == 0)
						{
							if (tlen > 0)
							{
								info.ssid.assign(reinterpret_cast<const char*>(val), tlen);
							}
						}
						else if ((tag == 1 || tag == 50) && tlen > 0)
						{
							info.supportedRates.insert(info.supportedRates.end(), val, val + tlen);
						}
						else if (tag == 3 && tlen >= 1)
						{
							info.channel = val[0];
						}
						pos += tlen;
					}
					break;
				}
				case 3: // Reassociation Response
				{
					if (bodyLen >= 6)
					{
						info.capability = Le16(body + 0);
					}
					size_t pos = 6;
					while (pos + 2 <= bodyLen)
					{
						uint8_t tag = body[pos];
						uint8_t tlen = body[pos + 1];
						pos += 2;
						if (pos + tlen > bodyLen) break;
						const uint8_t* val = body + pos;
						if (tag == 0)
						{
							if (tlen > 0)
							{
								info.ssid.assign(reinterpret_cast<const char*>(val), tlen);
							}
						}
						else if ((tag == 1 || tag == 50) && tlen > 0)
						{
							info.supportedRates.insert(info.supportedRates.end(), val, val + tlen);
						}
						else if (tag == 3 && tlen >= 1)
						{
							info.channel = val[0];
						}
						pos += tlen;
					}
					break;
				}
				case 10: // Disassociation
				{
					if (bodyLen >= 2)
					{
						uint16_t reason = Le16(body + 0);
						std::ostringstream oss;
						oss << "Disassoc: [reason=" << reason << "]";
						info.info = oss.str();
					}
					break;
				}
				case 11: // Authentication
				{
					if (bodyLen >= 6)
					{
						uint16_t authAlgo = Le16(body + 0);
						uint16_t authSeq = Le16(body + 2);
						uint16_t status = Le16(body + 4);

						std::ostringstream oss;
						oss << "Auth: [algo=" << authAlgo << " seq=" << authSeq << " status=" << status << "]";
						info.info = oss.str();
					}
					break;
				}
				case 12: // Deauthentication
				{
					if (bodyLen >= 2)
					{
						uint16_t reason = Le16(body + 0);
						std::ostringstream oss;
						oss << "Deauth: [reason=" << reason << "]";
						info.info = oss.str();
					}
					break;
				}
				case 13: // Action frame
				{
					if (bodyLen >= 1)
					{
						uint8_t category = body[0];
						std::ostringstream oss;
						oss << "Action: [category=" << int(category) << "]";
						info.info = oss.str();
					}
					break;
				}
				default:
					break;
				}
			}
			catch (...)
			{
				info = WiFiInfo();
			}
		}
	}
	// !!! only Mgmt

	// subtypeName
	if (w.type == 0) // Mgmt
	{
		switch (w.subtype)
		{
		case 0: info.subtypeName = "Association Request"; break;
		case 1: info.subtypeName = "Association Response"; break;
		case 2: info.subtypeName = "Reassociation Request"; break;
		case 3: info.subtypeName = "Reassociation Response"; break;
		case 4: info.subtypeName = "Probe Request"; break;
		case 5: info.subtypeName = "Probe Response"; break;
		case 8: info.subtypeName = "Beacon"; break;
		case 9: info.subtypeName = "ATIM"; break;
		case 10: info.subtypeName = "Disassociation"; break;
		case 11: info.subtypeName = "Authentication"; break;
		case 12: info.subtypeName = "Deauthentication"; break;
		case 13: info.subtypeName = "Action"; break;
		default: info.subtypeName = "Mgmt(" + std::to_string(w.subtype) + ")"; break;
		}
	}
	else if (w.type == 1) // Control
	{
		switch (w.subtype)
		{
		case 8: info.subtypeName = "BlockAckReq"; break;
		case 9: info.subtypeName = "BlockAck"; break;
		case 10: info.subtypeName = "PS-Poll"; break;
		case 11: info.subtypeName = "RTS"; break;
		case 12: info.subtypeName = "CTS"; break;
		case 13: info.subtypeName = "ACK"; break;
		case 14: info.subtypeName = "CF-End"; break;
		case 15: info.subtypeName = "CF-End+CF-Ack"; break;
		default: info.subtypeName = "Ctrl(" + std::to_string(w.subtype) + ")"; break;
		}
	}
	else if (w.type == 2) // Data
	{
		switch (w.subtype)
		{
		case 0: info.subtypeName = "Data"; break;
		case 4: info.subtypeName = "Null Data"; break;
		case 8: info.subtypeName = "QoS Data"; break;
		case 12: info.subtypeName = "QoS Null"; break;
		default: info.subtypeName = "Data(" + std::to_string(w.subtype) + ")"; break;
		}
	}
	else
	{
		info.subtypeName = "Unknown";
	}
	// !!! subtypeName

	return info;
}

packet_sniffer_headers_handler::ParsedHeaders packet_sniffer_headers_handler::ParseLinkLayer(const uint8_t* data, size_t len, LinkType lt)
{
	if (!data || len == 0)
	{
		throw std::runtime_error("ParseLinkLayer(): Empty packet buffer");
	}
	ParsedHeaders out{};
	out.linkType = lt;
	auto ensure = [&](size_t need) {
		if (len < need)
		{
			throw std::runtime_error("ParseLinkLayer(): Truncated link-layer header");
		}
	};

	switch (lt)
	{
	case LinkType::Ethernet:
	{
		ensure(14);
		EthernetHeader eh{};
		std::memcpy(eh.dst.data(), data, 6);
		std::memcpy(eh.src.data(), data + 6, 6);
		eh.etherType = Be16(data + 12);
		size_t offset = 14;
		VLANInfo vi{};

		// EAPOL quick check (store metadata)
		if (eh.etherType == EtherType_EAPOL)
		{
			out.eth = eh;
			out.l2HeaderLen = offset;
			out.l3Offset = offset;
			if (len >= offset + 4)
			{
				EAPOLHeader e{};
				e.version = data[offset + 0];
				e.type = data[offset + 1];
				e.length = Be16(data + offset + 2);
				if (offset + 4 + e.length <= len)
				{
					out.eapol = e;
				}
			}
			out.l3ProtoGuess = L3Proto::Unknown;
			break;
		}

		// VLAN/QinQ chain
		if (eh.etherType == static_cast<uint16_t>(L3Proto::VLAN))
		{
			ensure(offset + 4);
			vi.hasOuter = true;
			vi.outerTCI = Be16(data + offset);
			eh.etherType = Be16(data + offset + 2);
			offset += 4;
			if (eh.etherType == static_cast<uint16_t>(L3Proto::VLAN) && len >= offset + 4)
			{
				vi.hasInner = true;
				vi.innerTCI = Be16(data + offset);
				eh.etherType = Be16(data + offset + 2);
				offset += 4;
			}
		}
		else if (eh.etherType == static_cast<uint16_t>(L3Proto::QinQ))
		{
			ensure(offset + 8);
			vi.hasOuter = true;
			vi.outerTCI = Be16(data + offset);
			(void)Be16(data + offset + 2);
			vi.hasInner = true;
			vi.innerTCI = Be16(data + offset + 4);
			eh.etherType = Be16(data + offset + 6);
			offset += 8;
		}

		out.eth = eh;
		if (vi.hasOuter || vi.hasInner)
		{
			out.vlan = vi;
		}

		// MPLS
		if (eh.etherType == static_cast<uint16_t>(L3Proto::MPLS_UC) ||
			eh.etherType == static_cast<uint16_t>(L3Proto::MPLS_MC))
		{
			size_t pos = offset;
			while (len >= pos + 4)
			{
				uint32_t word = Be32(data + pos);
				MPLSLabel ml{};
				ml.label = (word >> 12) & 0xFFFFF;
				ml.exp = (word >> 9) & 0x7;
				ml.bottom = ((word >> 8) & 0x1) != 0;
				ml.ttl = word & 0xFF;
				out.mpls.push_back(ml);
				pos += 4;
				if (ml.bottom)
				{
					break;
				}
			}
			out.l2HeaderLen = pos;
			out.l3Offset = pos;
			out.l3ProtoGuess = L3Proto::Unknown;
			break;
		}

		// PPPoE
		if (eh.etherType == static_cast<uint16_t>(L3Proto::PPPoE_Discovery) ||
			eh.etherType == static_cast<uint16_t>(L3Proto::PPPoE_Session))
		{
			ensure(offset + 6);
			PPPoEHeader pe{};
			pe.verType = data[offset + 0];
			pe.code = data[offset + 1];
			pe.sessionId = Be16(data + offset + 2);
			pe.length = Be16(data + offset + 4);
			out.pppoe = pe;
			size_t pppoePayloadStart = offset + 6;
			if (pppoePayloadStart + pe.length > len)
			{
				throw std::runtime_error("ParseLinkLayer(): PPPoE length beyond packet");
			}
			offset = pppoePayloadStart;

			if (eh.etherType == static_cast<uint16_t>(L3Proto::PPPoE_Session))
			{
				if (pe.length < 2)
				{
					throw std::runtime_error("ParseLinkLayer(): PPPoE Session too short for PPP protocol");
				}
				ensure(offset + 2);
				PPPHeader ph{};
				ph.protocol = Be16(data + offset);
				out.ppp = ph;
				offset += 2;
				switch (ph.protocol)
				{
					case 0x0021: out.l3ProtoGuess = L3Proto::IPv4; break;
					case 0x0057: out.l3ProtoGuess = L3Proto::IPv6; break;
					default:     out.l3ProtoGuess = L3Proto::Unknown; break;
				}
			}
			else
			{
				out.l3ProtoGuess = L3Proto::Unknown;
			}
			out.l2HeaderLen = offset;
			out.l3Offset = offset;
			break;
		}

		// Normal EtherType -> L3
		out.l2HeaderLen = offset;
		out.l3Offset = offset;
		switch (eh.etherType)
		{
			case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
			case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
			case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
			case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
			default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
		}
		break;
	}

	case LinkType::LinuxCooked:
	{
		ensure(16);
		LinuxCookedHeader sh{};
		sh.packetType = Be16(data + 0);
		sh.addrType = Be16(data + 2);
		sh.addrLen = Be16(data + 4);
		{
			size_t n = (std::min)(static_cast<size_t>(sh.addrLen), sh.addr.size());
			std::memcpy(sh.addr.data(), data + 6, n);
			if (n < sh.addr.size())
			{
				std::memset(sh.addr.data() + n, 0, sh.addr.size() - n);
			}
		}
		sh.protocol = Be16(data + 14);
		out.sll = sh;
		out.l2HeaderLen = 16;
		out.l3Offset = 16;
		switch (sh.protocol)
		{
			case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
			case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
			case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
			case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
			default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
		}
		break;
	}

	case LinkType::LinuxCooked2:
	{
		ensure(20);
		LinuxCooked2Header sh{};
		sh.protocol = Be16(data + 0);
		sh.packetType = data[2];
		sh.reserved = data[3];
		sh.addrType = Be16(data + 4);
		sh.addrLen = Be16(data + 6);
		{
			size_t n = (std::min)(static_cast<size_t>(sh.addrLen), sh.addr.size());
			std::memcpy(sh.addr.data(), data + 8, n);
			if (n < sh.addr.size())
			{
				std::memset(sh.addr.data() + n, 0, sh.addr.size() - n);
			}
		}
		out.sll2 = sh;
		out.l2HeaderLen = 20;
		out.l3Offset = 20;
		switch (sh.protocol)
		{
			case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
			case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
			case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
			case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
			default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
		}
		break;
	}

	case LinkType::Null:
	case LinkType::Loop:
	{
		ensure(4);
		out.l2HeaderLen = 4;
		out.l3Offset = 4;
		NullLoopHeader nh{};
		if (lt == LinkType::Loop)
		{
			// DLT_LOOP is always network byte order(big - endian)
			nh.family = Be32(data);
		}
		else
		{
			// DLT_NULL is host-endian on the capturing machine
			std::memcpy(&nh.family, data, sizeof(uint32_t));

			// Prepare reversed version for offline portability
			uint32_t familyR = ((nh.family & 0x000000FF) << 24) |
							   ((nh.family & 0x0000FF00) << 8)  |
							   ((nh.family & 0x00FF0000) >> 8)  |
							   ((nh.family & 0xFF000000) >> 24);

			// Compare both raw and reversed against AF_INET/AF_INET6
			if (nh.family == static_cast<uint32_t>(AF_INET) || familyR == static_cast<uint32_t>(AF_INET))
			{
				nh.family = static_cast<uint32_t>(AF_INET);
			}
			else if (nh.family == static_cast<uint32_t>(AF_INET6) || familyR == static_cast<uint32_t>(AF_INET6))
			{
				nh.family = static_cast<uint32_t>(AF_INET6);
			}
		}
		out.nullLoop = nh;
		if (nh.family == static_cast<uint32_t>(AF_INET))
		{
			out.l3ProtoGuess = L3Proto::IPv4;
		}
		else if (nh.family == static_cast<uint32_t>(AF_INET6))
		{
			out.l3ProtoGuess = L3Proto::IPv6;
		}
		else if (len >= out.l3Offset + 1)
		{
			uint8_t v = data[out.l3Offset] >> 4;
			if (v == 4)      out.l3ProtoGuess = L3Proto::IPv4;
			else if (v == 6) out.l3ProtoGuess = L3Proto::IPv6;
			else             out.l3ProtoGuess = L3Proto::Unknown;
		}
		else
		{
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		break;
	}

	case LinkType::Raw:
	{
		out.l2HeaderLen = 0;
		out.l3Offset = 0;
		if (len >= 1)
		{
			uint8_t v = data[0] >> 4;
			if (v == 4)      out.l3ProtoGuess = L3Proto::IPv4;
			else if (v == 6) out.l3ProtoGuess = L3Proto::IPv6;
			else             out.l3ProtoGuess = L3Proto::Unknown;
		}
		else
		{
			throw std::runtime_error("ParseLinkLayer(): Truncated RAW packet");
		}
		break;
	}

	case LinkType::PPP:
	case LinkType::PPPSerial:
	{
		ensure(2);
		size_t offset = 0;
		if (len >= 2 && data[0] == 0xFF && data[1] == 0x03)
		{
			offset = 2;
			ensure(offset + 2);
		}
		PPPHeader ph{};
		ph.protocol = Be16(data + offset);
		out.ppp = ph;
		out.l2HeaderLen = offset + 2;
		out.l3Offset = offset + 2;
		switch (ph.protocol)
		{
			case 0x0021: out.l3ProtoGuess = L3Proto::IPv4; break;
			case 0x0057: out.l3ProtoGuess = L3Proto::IPv6; break;
			default:     out.l3ProtoGuess = L3Proto::Unknown; break;
		}
		break;
	}

	case LinkType::PPPEther:
	{
		ensure(6);
		PPPoEHeader pe{};
		pe.verType = data[0];
		pe.code = data[1];
		pe.sessionId = Be16(data + 2);
		pe.length = Be16(data + 4);
		out.pppoe = pe;
		size_t pppoePayloadStart = 6;
		if (pppoePayloadStart + pe.length > len)
		{
			throw std::runtime_error("ParseLinkLayer(): PPPoE length beyond packet");
		}
		size_t offset = pppoePayloadStart;

		if (pe.code == 0x00)
		{
			if (pe.length < 2)
			{
				throw std::runtime_error("ParseLinkLayer(): PPPoE Session too short for PPP protocol");
			}
			ensure(offset + 2);
			PPPHeader ph{};
			ph.protocol = Be16(data + offset);
			out.ppp = ph;
			offset += 2;
			switch (ph.protocol)
			{
				case 0x0021: out.l3ProtoGuess = L3Proto::IPv4; break;
				case 0x0057: out.l3ProtoGuess = L3Proto::IPv6; break;
				default:     out.l3ProtoGuess = L3Proto::Unknown; break;
			}
		}
		else
		{
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		out.l2HeaderLen = offset;
		out.l3Offset = offset;
		break;
	}

	case LinkType::IEEE80211:
	{
		auto wmac = ParseWiFiMacHeader(data, len);
		out.wifiMac = wmac;
		size_t llc = wmac.macHeaderLen;
		out.l2HeaderLen = llc;
		// If protected, LLC/SNAP is encrypted
		if (wmac.protectedFrame)
		{
			out.l3Offset = llc;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		else if (len >= llc + 8 &&
			data[llc + 0] == 0xAA && data[llc + 1] == 0xAA && data[llc + 2] == 0x03)
		{
			uint16_t etherType = Be16(data + llc + 6);
			out.l3Offset = llc + 8;
			switch (etherType)
			{
				case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
				case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
				case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
				case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
				default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
			}
		}
		else
		{
			out.l3Offset = llc;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		out.wifiMac->info = TryParseWifi(out, data, len);
		break;
	}

	case LinkType::Radiotap:
	{
		ensure(8);
		RadiotapHeader rh{};
		rh.version = data[0];
		rh.pad = data[1];
		rh.len = Le16(data + 2);
		out.radiotap = rh;
		if (rh.len < 8)
		{
			throw std::runtime_error("ParseLinkLayer(): Radiotap header length too small");
		}
		if (len < rh.len)
		{
			throw std::runtime_error("ParseLinkLayer(): Truncated Radiotap header");
		}
		size_t offset = rh.len;
		auto wmac = ParseWiFiMacHeader(data + offset, len - offset);
		out.wifiMac = wmac;
		size_t llc = offset + wmac.macHeaderLen;
		out.l2HeaderLen = llc;
		// If protected, LLC/SNAP is encrypted
		if (wmac.protectedFrame)
		{
			out.l3Offset = llc;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		else if (len >= llc + 8 &&
			data[llc + 0] == 0xAA && data[llc + 1] == 0xAA && data[llc + 2] == 0x03)
		{
			uint16_t etherType = Be16(data + llc + 6);
			out.l3Offset = llc + 8;
			switch (etherType)
			{
				case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
				case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
				case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
				case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
				default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
			}
		}
		else
		{
			out.l3Offset = llc;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		out.wifiMac->info = TryParseWifi(out, data, len);
		break;
	}

	case LinkType::AVS:
	{
		ensure(4);
		AVSHeader ah{};
		ah.len = Le32(data);
		out.avs = ah;
		if (ah.len < 4)
		{
			throw std::runtime_error("ParseLinkLayer(): AVS header length too small");
		}
		if (len < ah.len)
		{
			throw std::runtime_error("ParseLinkLayer(): Truncated AVS header");
		}
		size_t offset = ah.len;
		auto wmac = ParseWiFiMacHeader(data + offset, len - offset);
		out.wifiMac = wmac;
		size_t llc = offset + wmac.macHeaderLen;
		out.l2HeaderLen = llc;
		// If protected, LLC/SNAP is encrypted
		if (wmac.protectedFrame)
		{
			out.l3Offset = llc;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		else if (len >= llc + 8 &&
			data[llc + 0] == 0xAA && data[llc + 1] == 0xAA && data[llc + 2] == 0x03)
		{
			uint16_t etherType = Be16(data + llc + 6);
			out.l3Offset = llc + 8;
			switch (etherType)
			{
				case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
				case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
				case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
				case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
				default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
			}
		}
		else
		{
			out.l3Offset = llc;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		out.wifiMac->info = TryParseWifi(out, data, len);
		break;
	}

	case LinkType::FDDI:
	{
		ensure(13);
		FDDIHeader fh{};
		fh.frameControl = data[0];
		std::memcpy(fh.dst, data + 1, 6);
		std::memcpy(fh.src, data + 7, 6);
		out.fddi = fh;
		size_t offset = 13;
		out.l2HeaderLen = offset;
		if (len >= offset + 8 &&
			data[offset + 0] == 0xAA && data[offset + 1] == 0xAA && data[offset + 2] == 0x03)
		{
			uint16_t etherType = Be16(data + offset + 6);
			out.l3Offset = offset + 8;
			switch (etherType)
			{
				case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
				case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
				case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
				case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
				default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
			}
		}
		else
		{
			out.l3Offset = offset;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		break;
	}

	case LinkType::ATM_RFC1483:
	{
		size_t offset = 0;
		out.l2HeaderLen = 0;
		if (len >= 8 &&
			data[0] == 0xAA && data[1] == 0xAA && data[2] == 0x03)
		{
			ATM1483Header ah{};
			ah.hasLLC = true;
			ah.etherType = Be16(data + 6);
			out.atm = ah;
			out.l2HeaderLen = 8;
			out.l3Offset = 8;
			switch (ah.etherType)
			{
				case static_cast<uint16_t>(L3Proto::IPv4): out.l3ProtoGuess = L3Proto::IPv4; break;
				case static_cast<uint16_t>(L3Proto::IPv6): out.l3ProtoGuess = L3Proto::IPv6; break;
				case static_cast<uint16_t>(L3Proto::ARP):  out.l3ProtoGuess = L3Proto::ARP;  break;
				case static_cast<uint16_t>(L3Proto::RARP): out.l3ProtoGuess = L3Proto::RARP;  break;
				default:                                   out.l3ProtoGuess = L3Proto::Unknown; break;
			}
		}
		else
		{
			out.l3Offset = offset;
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		break;
	}

	case LinkType::MPLS:
	{
		size_t pos = 0;
		while (len >= pos + 4)
		{
			uint32_t word = Be32(data + pos);
			MPLSLabel ml{};
			ml.label = (word >> 12) & 0xFFFFF;
			ml.exp = (word >> 9) & 0x7;
			ml.bottom = ((word >> 8) & 0x1) != 0;
			ml.ttl = word & 0xFF;
			out.mpls.push_back(ml);
			pos += 4;
			if (ml.bottom)
			{
				break;
			}
		}
		out.l2HeaderLen = pos;
		out.l3Offset = pos;
		if (len >= pos + 1)
		{
			uint8_t v = data[pos] >> 4;
			if (v == 4)      out.l3ProtoGuess = L3Proto::IPv4;
			else if (v == 6) out.l3ProtoGuess = L3Proto::IPv6;
			else if (len >= pos + 8 && data[pos] == 0xAA && data[pos + 1] == 0xAA && data[pos + 2] == 0x03)
			{
				uint16_t et = Be16(data + pos + 6);
				if (et == static_cast<uint16_t>(L3Proto::IPv4))      out.l3ProtoGuess = L3Proto::IPv4;
				else if (et == static_cast<uint16_t>(L3Proto::IPv6)) out.l3ProtoGuess = L3Proto::IPv6;
				else if (et == static_cast<uint16_t>(L3Proto::ARP))  out.l3ProtoGuess = L3Proto::ARP;
				else if (et == static_cast<uint16_t>(L3Proto::RARP)) out.l3ProtoGuess = L3Proto::RARP;
				out.l3Offset = pos + 8;
			}
			else
			{
				out.l3ProtoGuess = L3Proto::Unknown;
			}
		}
		else
		{
			out.l3ProtoGuess = L3Proto::Unknown;
		}
		break;
	}

	case LinkType::DOCSIS:
	{
		// Real DOCSIS has variable headers; here - only mark presence
		ensure(2);
		DOCSISHeader dh{};
		dh.dst = data[0];
		dh.src = data[1];
		out.docsis = dh;
		out.l2HeaderLen = 2;
		out.l3Offset = 2;
		// Heuristic: check first nibble for IPv4/IPv6
		if (len >= 2 + 1)
		{
			uint8_t v = data[2] >> 4;
			if (v == 4)      out.l3ProtoGuess = L3Proto::IPv4;
			else if (v == 6) out.l3ProtoGuess = L3Proto::IPv6;
			else             out.l3ProtoGuess = L3Proto::Unknown;
		}
		break;
	}

	case LinkType::PFLOG:
	{
		ensure(20); // minimal header size: 4 control bytes + 16-char ifname
		PFLogHeader ph{};
		ph.length = data[0];
		ph.af = data[1];
		ph.action = data[2];
		ph.reason = data[3];
		std::memcpy(ph.ifname, data + 4, 16);
		if (ph.length < 20 || len < ph.length)
		{
			throw std::runtime_error("ParseLinkLayer(): PFLOG header length invalid/beyond captured packet");
		}
		out.l2HeaderLen = ph.length;
		out.l3Offset = ph.length;
		if (ph.af == AF_INET)       out.l3ProtoGuess = L3Proto::IPv4;
		else if (ph.af == AF_INET6) out.l3ProtoGuess = L3Proto::IPv6;
		else                        out.l3ProtoGuess = L3Proto::Unknown;
		out.pflog = ph;
		break;
	}

	case LinkType::IPNET:
	{
		ensure(16);
		IPNetHeader ih{};
		ih.ipnet_family = Be32(data + 0);
		ih.ipnet_ifindex = Be32(data + 4);
		ih.ipnet_flags = Be32(data + 8);
		ih.ipnet_hdrlen = Be32(data + 12);
		if (ih.ipnet_hdrlen < 16 || len < ih.ipnet_hdrlen)
		{
			throw std::runtime_error("ParseLinkLayer(): IPNET header length invalid/beyond captured packet");
		}
		out.l2HeaderLen = ih.ipnet_hdrlen;
		out.l3Offset = ih.ipnet_hdrlen;
		if (ih.ipnet_family == AF_INET)       out.l3ProtoGuess = L3Proto::IPv4;
		else if (ih.ipnet_family == AF_INET6) out.l3ProtoGuess = L3Proto::IPv6;
		else                                  out.l3ProtoGuess = L3Proto::Unknown;
		out.ipnet = ih;
		break;
	}

	default:
	{
		out.l2HeaderLen = 0;
		out.l3Offset = 0;
		out.l3ProtoGuess = L3Proto::Unknown;
		break;
	}
	}

	if (out.l3Offset > len)
	{
		throw std::runtime_error("ParseLinkLayer(): Computed L3 offset beyond packet size");
	}
	return out;
}

packet_sniffer_headers_handler::IPv4Header packet_sniffer_headers_handler::ParseIPv4(const uint8_t* data, size_t len)
{
	if (len < 20)
	{
		throw std::runtime_error("ParseIPv4(): Truncated IPv4 header");
	}
	if ((data[0] >> 4) != 4)
	{
		throw std::runtime_error("ParseIPv4(): Invalid version (not IPv4)");
	}
	IPv4Header h{};
	h.versionIhl = data[0];
	const uint8_t ihl = h.versionIhl & 0x0F;
	if (ihl < 5)
	{
		throw std::runtime_error("ParseIPv4(): Invalid IHL");
	}
	h.tos = data[1];
	h.totalLength = Be16(data + 2);
	h.identification = Be16(data + 4);
	h.flagsFragOffset = Be16(data + 6);
	h.ttl = data[8];
	h.protocol = data[9];
	h.checksum = Be16(data + 10);
	h.src = Be32(data + 12);
	h.dst = Be32(data + 16);
	const size_t ihlBytes = size_t(ihl) * 4;
	if (len < ihlBytes)
	{
		throw std::runtime_error("ParseIPv4(): Truncated per IHL");
	}
	return h;
}

packet_sniffer_headers_handler::IPv6Header packet_sniffer_headers_handler::ParseIPv6(const uint8_t* data, size_t len)
{
	if (len < 40)
	{
		throw std::runtime_error("ParseIPv6(): Truncated IPv6 header");
	}
	uint8_t ver = (data[0] >> 4) & 0x0F;
	if (ver != 6)
	{
		throw std::runtime_error("ParseIPv6(): Invalid version (not IPv6)");
	}
	IPv6Header h{};
	h.verClassFlow = Be32(data + 0);
	h.payloadLen = Be16(data + 4);
	h.nextHeader = data[6];
	h.hopLimit = data[7];
	std::memcpy(h.src.data(), data + 8, 16);
	std::memcpy(h.dst.data(), data + 24, 16);
	return h;
}

packet_sniffer_headers_handler::ARPHeader packet_sniffer_headers_handler::ParseARP(const uint8_t* data, size_t len)
{
	if (len < 8)
	{
		throw std::runtime_error("ParseARP(): Truncated ARP base");
	}
	ARPHeader h{};
	h.htype = Be16(data);
	h.ptype = Be16(data + 2);
	h.hlen = data[4];
	h.plen = data[5];
	h.oper = Be16(data + 6);
	if (!(h.htype == 1 && h.ptype == 0x0800 && h.hlen == 6 && h.plen == 4))
	{
		throw std::runtime_error("ParseARP(): Unsupported ARP hlen/plen");
	}
	const size_t need = 8 + h.hlen + h.plen + h.hlen + h.plen;
	if (len < need)
	{
		throw std::runtime_error("ParseARP(): Truncated ARP addresses");
	}
	std::memcpy(h.sha.data(), data + 8, h.sha.size());
	h.spa = Be32(data + 8 + h.hlen);
	std::memcpy(h.tha.data(), data + 8 + h.hlen + h.plen, h.tha.size());
	h.tpa = Be32(data + 8 + h.hlen + h.plen + h.hlen);
	return h;
}

packet_sniffer_headers_handler::RARPHeader packet_sniffer_headers_handler::ParseRARP(const uint8_t* data, size_t len)
{
	if (len < 8)
	{
		throw std::runtime_error("ParseRARP(): Truncated RARP base");
	}
	RARPHeader h{};
	h.htype = Be16(data);
	h.ptype = Be16(data + 2);
	h.hlen = data[4];
	h.plen = data[5];
	h.oper = Be16(data + 6);
	if (!(h.htype == 1 && h.ptype == 0x0800 && h.hlen == 6 && h.plen == 4))
	{
		throw std::runtime_error("ParseRARP(): Unsupported RARP hlen/plen");
	}
	const size_t need = 8 + h.hlen + h.plen + h.hlen + h.plen;
	if (len < need)
	{
		throw std::runtime_error("ParseRARP(): Truncated RARP addresses");
	}
	std::memcpy(h.sha.data(), data + 8, h.sha.size());
	h.spa = Be32(data + 8 + h.hlen);
	std::memcpy(h.tha.data(), data + 8 + h.hlen + h.plen, h.tha.size());
	h.tpa = Be32(data + 8 + h.hlen + h.plen + h.hlen);
	return h;
}

packet_sniffer_headers_handler::TCPHeader packet_sniffer_headers_handler::ParseTCP(const uint8_t* data, size_t len)
{
	if (len < 20)
	{
		throw std::runtime_error("ParseTCP(): Truncated TCP header");
	}
	TCPHeader h{};
	h.srcPort = Be16(data);
	h.dstPort = Be16(data + 2);
	h.seq = Be32(data + 4);
	h.ack = Be32(data + 8);
	h.dataOffset = (data[12] >> 4) & 0xF;
	h.flags = data[13];
	h.window = Be16(data + 14);
	h.checksum = Be16(data + 16);
	h.urgent = Be16(data + 18);
	return h;
}

packet_sniffer_headers_handler::UDPHeader packet_sniffer_headers_handler::ParseUDP(const uint8_t* data, size_t len)
{
	if (len < 8)
	{
		throw std::runtime_error("ParseUDP(): Truncated UDP header");
	}
	UDPHeader h{};
	h.srcPort = Be16(data);
	h.dstPort = Be16(data + 2);
	h.length = Be16(data + 4);
	h.checksum = Be16(data + 6);
	return h;
}

packet_sniffer_headers_handler::ICMPv4Header packet_sniffer_headers_handler::ParseICMPv4(const uint8_t* data, size_t len)
{
	if (len < 8)
	{
		throw std::runtime_error("ParseICMPv4(): Truncated ICMPv4 header");
	}
	ICMPv4Header h{};
	h.type = data[0];
	h.code = data[1];
	h.checksum = Be16(data + 2);
	h.rest = Be32(data + 4);
	return h;
}

packet_sniffer_headers_handler::ICMPv6Header packet_sniffer_headers_handler::ParseICMPv6(const uint8_t* data, size_t len)
{
	if (len < 8)
	{
		throw std::runtime_error("ParseICMPv6(): Truncated ICMPv6 header");
	}
	ICMPv6Header h{};
	h.type = data[0];
	h.code = data[1];
	h.checksum = Be16(data + 2);
	h.rest = Be32(data + 4);
	return h;
}

packet_sniffer_headers_handler::ParsedL3L4 packet_sniffer_headers_handler::ParseL3L4(const ParsedHeaders& ph, const uint8_t* pkt, size_t pktLen)
{
	ParsedL3L4 out{};
	if (ph.l3Offset > pktLen)
	{
		throw std::runtime_error("ParseL3L4(): L3 offset beyond packet length");
	}
	const uint8_t* l3 = pkt + ph.l3Offset;
	size_t l3len = pktLen - ph.l3Offset;

	switch (ph.l3ProtoGuess)
	{
	case L3Proto::IPv4:
	{
		auto ip = ParseIPv4(l3, l3len);
		out.ipv4 = ip;
		size_t ihlBytes = static_cast<size_t>((ip.versionIhl & 0x0F) * 4);
		if (ihlBytes < 20 || l3len < ihlBytes)
		{
			throw std::runtime_error("ParseL3L4(): Truncated IPv4 IHL");
		}
		size_t ipDatagramLen = (std::min)(l3len, static_cast<size_t>(ip.totalLength));
		if (ipDatagramLen < ihlBytes)
		{
			throw std::runtime_error("ParseL3L4(): IPv4 totalLength < IHL");
		}
		out.l4Offset = ph.l3Offset + ihlBytes;
		if (pktLen < out.l4Offset)
		{
			throw std::runtime_error("ParseL3L4(): L4 offset beyond packet length (IPv4)");
		}
		const uint8_t* l4 = pkt + out.l4Offset;
		size_t l4len = (ph.l3Offset + ipDatagramLen > out.l4Offset) ? (ph.l3Offset + ipDatagramLen - out.l4Offset) : 0;

		// IPv4 fragmentation check
		uint16_t fragField = ip.flagsFragOffset;
		uint16_t fragOffset = fragField & 0x1FFF;
		bool moreFrags = (fragField & 0x2000) != 0;
		out.ipv4Fragmented = (fragOffset != 0) || moreFrags;
		out.fragOffset = fragOffset;
		out.moreFragments = moreFrags;
		
		// If not the first fragment, skip L4 parsing
		if (out.ipv4Fragmented && fragOffset != 0)
		{
			out.payloadOffset = out.l4Offset;
			break;
		}

		if (ip.protocol == 6)
		{
			if (l4len < 20)
			{
				// Not enough data for TCP header (fragmented)
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto tcp = ParseTCP(l4, l4len);
			size_t tcpHdrLen = static_cast<size_t>(tcp.dataOffset) * 4;
			if (tcp.dataOffset < 5 || l4len < tcpHdrLen)
			{
				// Incomplete TCP header due to fragmentation
				out.payloadOffset = out.l4Offset;
				break;
			}
			out.tcp = tcp;
			out.payloadOffset = out.l4Offset + tcpHdrLen;
		}
		else if (ip.protocol == 17)
		{
			if (l4len < 8)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto udp = ParseUDP(l4, l4len);
			out.udp = udp;
			out.payloadOffset = out.l4Offset + 8;
		}
		else if (ip.protocol == 1)
		{
			if (l4len < 8)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto icmp = ParseICMPv4(l4, l4len);
			out.icmp4 = icmp;
			out.payloadOffset = out.l4Offset + 8;
		}
		else if (ip.protocol == 132)
		{
			if (l4len < 12)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto sctph = ParseSCTPCommon(l4, l4len);
			out.sctp = sctph;
			out.sctpChunks = ParseSCTPChunks(l4 + 12, l4len - 12);
			out.payloadOffset = out.l4Offset + 12;
		}
		else if (ip.protocol == 47)
		{
			auto greh = ParseGRE(l4, l4len);
			out.gre = greh;
			out.payloadOffset = out.l4Offset + greh.headerLen;
		}
		else if (ip.protocol == 51)
		{
			auto ahh = ParseAH(l4, l4len);
			out.ah = ahh;
			out.payloadOffset = out.l4Offset + ahh.headerLen;
		}
		else if (ip.protocol == 50)
		{
			auto esph = ParseESP(l4, l4len);
			out.esp = esph;
			out.payloadOffset = out.l4Offset + 8;
		}
		else
		{
			out.payloadOffset = out.l4Offset;
		}
		break;
	}
	case L3Proto::IPv6:
	{
		auto ip6 = ParseIPv6(l3, l3len);
		out.ipv6 = ip6;
		uint8_t nh = ip6.nextHeader;

		size_t l4off = ph.l3Offset + 40;
		size_t l4len = pktLen - l4off;

		// Walk extension headers, detect Fragment
		bool fragmented = false;
		uint16_t fragOffset = 0;
		bool moreFrags = false;
		uint32_t fragId = 0;
		size_t newOff = l4off;
		size_t remain = l4len;
		while (true)
		{
			if (nh == 44) // Fragment Header
			{
				if (remain < 8) break;
				fragmented = true;
				fragOffset = ((pkt[newOff + 2] << 5) | (pkt[newOff + 3] >> 3)) & 0x1FFF;
				moreFrags = (pkt[newOff + 3] & 0x1) != 0;
				fragId = Be32(pkt + newOff + 4);
				nh = pkt[newOff]; // Next Header field
				newOff += 8;
				remain -= 8;
				break; // stop at fragment header
			}
			if (nh == 0 || nh == 60 || nh == 43)
			{
				if (remain < 2) break;
				uint8_t next = pkt[newOff];
				uint8_t hdrLen = pkt[newOff + 1];
				nh = next;
				size_t adv = (hdrLen + 1) * 8;
				if (remain < adv) break;
				newOff += adv;
				remain -= adv;
				continue;
			}
			break;
		}
		l4off = newOff;
		l4len = pktLen - l4off;
		out.ipv6Fragmented = fragmented;
		out.fragOffset = fragOffset;
		out.moreFragments = moreFrags;
		out.ipv6FragId = fragId;
		
		out.l4Offset = l4off;

		if (fragmented && fragOffset != 0)
		{
			out.payloadOffset = out.l4Offset;
			break;
		}

		const uint8_t* l4 = pkt + out.l4Offset;

		if (nh == 6)
		{
			if (l4len < 20)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto tcp = ParseTCP(l4, l4len);
			size_t tcpHdrLen = static_cast<size_t>(tcp.dataOffset) * 4;
			if (tcp.dataOffset < 5 || l4len < tcpHdrLen)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			out.tcp = tcp;
			out.payloadOffset = out.l4Offset + tcpHdrLen;
		}
		else if (nh == 17)
		{
			if (l4len < 8)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto udp = ParseUDP(l4, l4len);
			out.udp = udp;
			out.payloadOffset = out.l4Offset + 8;
		}
		else if (nh == 58)
		{
			if (l4len < 8)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto icmp6 = ParseICMPv6(l4, l4len);
			out.icmp6 = icmp6;
			out.payloadOffset = out.l4Offset + 8;
		}
		else if (nh == 132)
		{
			if (l4len < 12)
			{
				out.payloadOffset = out.l4Offset;
				break;
			}
			auto sctph = ParseSCTPCommon(l4, l4len);
			out.sctp = sctph;
			out.sctpChunks = ParseSCTPChunks(l4 + 12, l4len - 12);
			out.payloadOffset = out.l4Offset + 12;
		}
		else if (nh == 47)
		{
			auto greh = ParseGRE(l4, l4len);
			out.gre = greh;
			out.payloadOffset = out.l4Offset + greh.headerLen;
		}
		else if (nh == 51)
		{
			auto ahh = ParseAH(l4, l4len);
			out.ah = ahh;
			out.payloadOffset = out.l4Offset + ahh.headerLen;
		}
		else if (nh == 50)
		{
			auto esph = ParseESP(l4, l4len);
			out.esp = esph;
			out.payloadOffset = out.l4Offset + 8;
		}
		else
		{
			out.payloadOffset = out.l4Offset;
		}
		break;
	}
	case L3Proto::ARP:
	{
		auto arp = ParseARP(l3, l3len);
		out.arp = arp;
		size_t arpLen = 8 + arp.hlen + arp.plen + arp.hlen + arp.plen;
		out.payloadOffset = ph.l3Offset + arpLen;
		break;
	}
	case L3Proto::RARP:
	{
		auto rarp = ParseRARP(l3, l3len);
		out.rarp = rarp;
		size_t rarpLen = 8 + rarp.hlen + rarp.plen + rarp.hlen + rarp.plen;
		out.payloadOffset = ph.l3Offset + rarpLen;
		break;
	}
	case L3Proto::Unknown:
	{
		// LLC/SNAP heuristic if present
		if (l3len >= 8 && l3[0] == 0xAA && l3[1] == 0xAA && l3[2] == 0x03)
		{
			uint16_t et = Be16(l3 + 6);
			ParsedHeaders tmp = ph;
			if (et == static_cast<uint16_t>(L3Proto::IPv4))      tmp.l3ProtoGuess = L3Proto::IPv4;
			else if (et == static_cast<uint16_t>(L3Proto::IPv6)) tmp.l3ProtoGuess = L3Proto::IPv6;
			else if (et == static_cast<uint16_t>(L3Proto::ARP))  tmp.l3ProtoGuess = L3Proto::ARP;
			else if (et == static_cast<uint16_t>(L3Proto::RARP)) tmp.l3ProtoGuess = L3Proto::RARP;
			tmp.l3Offset = ph.l3Offset + 8;
			return ParseL3L4(tmp, pkt, pktLen);
		}
		out.payloadOffset = ph.l3Offset;
		break;
	}
	}
	if (out.payloadOffset > pktLen)
	{
		out.payloadOffset = pktLen;
	}
	return out;
}

bool packet_sniffer_headers_handler::LooksLikeSmtpBanner(const uint8_t* p, size_t n, uint16_t srcPort, uint16_t dstPort)
{
	return (n >= 4 && std::memcmp(p, "220 ", 4) == 0 &&
		(srcPort == 25 || srcPort == 587 ||
		 dstPort == 25 || dstPort == 587));
}

bool packet_sniffer_headers_handler::LooksLikeFtpBanner(const uint8_t* p, size_t n, uint16_t srcPort, uint16_t dstPort)
{
	return (n >= 4 && std::memcmp(p, "220 ", 4) == 0 && (srcPort == 21 || dstPort == 21));
}

bool packet_sniffer_headers_handler::LooksLikeSshBanner(const uint8_t* p, size_t n)
{
	// SSH identification string begins with "SSH-" (RFC 4253)
	return (n >= 4 && std::memcmp(p, "SSH-", 4) == 0);
}

packet_sniffer_headers_handler::ParsedL7 packet_sniffer_headers_handler::ParseL7(const ParsedL3L4& l3l4, const uint8_t* pkt, size_t pktLen)
{
	ParsedL7 out{};
	if (l3l4.udp)
	{
		uint16_t sport = l3l4.udp->srcPort, dport = l3l4.udp->dstPort;
		size_t pay = l3l4.payloadOffset;
		if (pktLen > pay)
		{
			const uint8_t* p = pkt + pay;
			size_t n = pktLen - pay;
			// DNS UDP 53
			if (sport == 53 || dport == 53)
			{
				try { out.dns = ParseDNSMessage(p, n); }
				catch (...) {}
			}
			// DHCPv4 UDP 67/68
			if ((sport == 67 && dport == 68) || (sport == 68 && dport == 67))
			{
				try { out.dhcp4 = ParseDHCPv4Message(p, n); }
				catch (...) {}
			}
			// DHCPv6 UDP 546/547
			if ((sport == 546 && dport == 547) || (sport == 547 && dport == 546))
			{
				try { out.dhcp6 = ParseDHCPv6Message(p, n); }
				catch (...) {}
			}
		}
	}
	if (l3l4.tcp)
	{
		size_t pay = l3l4.payloadOffset;
		if (pktLen > pay)
		{
			const uint8_t* p = pkt + pay;
			size_t n = pktLen - pay;
			out.httpRequest = LooksLikeHttpRequest(p, n);
			out.httpResponse = LooksLikeHttpResponse(p, n);

			bool likelyTls = (n >= 5 && p[0] == 22 && p[1] == 3);
			bool tlsPort = (l3l4.tcp->srcPort == 443 || l3l4.tcp->dstPort == 443 ||
				l3l4.tcp->srcPort == 8443 || l3l4.tcp->dstPort == 8443);

			if (tlsPort || (likelyTls && !out.httpRequest && !out.httpResponse))
			{
				out.tlsSni = ParseTLSSNI_ClientHello(p, n);
			}

			out.smtpBanner = LooksLikeSmtpBanner(p, n, l3l4.tcp->srcPort, l3l4.tcp->dstPort);
			out.ftpBanner = LooksLikeFtpBanner(p, n, l3l4.tcp->srcPort, l3l4.tcp->dstPort);
			out.sshBanner = LooksLikeSshBanner(p, n);
		}
	}
	// DTLS ClientHello heuristic (UDP): try SNI
	if (l3l4.udp && pktLen > l3l4.payloadOffset)
	{
		const uint8_t* p = pkt + l3l4.payloadOffset;
		size_t n = pktLen - l3l4.payloadOffset;
		// ContentType=22 and version major=0xFE (~DTLS 1.x)
		if (n >= 13 && p[0] == 22 && p[1] == 0xFE)
		{
			if (!out.tlsSni)
			{
				out.tlsSni = ParseDTLSSNI_ClientHello(p, n);
			}
		}
	}
	return out;
}
