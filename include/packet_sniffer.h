#pragma once
#ifndef PACKET_SNIFFER_H
#define PACKET_SNIFFER_H

#include <iostream>
#include <sstream>
#include <locale>
#include <thread>
#include <chrono>
#include <csignal>
#include <atomic>

#include <pcap.h>

#include "console_key.h"
#include "privilege_check.h"
#include "utf8path.h"
#include "app_paths.h"
#include "interruptible_sleep.h"
#include "packet_sniffer_settings.h"
#include "packet_sniffer_packet_handler.h"

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif


namespace packet_sniffer
{
	class PacketSniffer;

	// Struct for Packet handler
	struct structForPacketHandler
	{
	public:
		structForPacketHandler()
		{
			structForPacketHandler(nullptr);
		}
		structForPacketHandler(packet_sniffer::PacketSniffer* par_ptrPacketSniffer, const std::string& par_info = "")
			: m_ptrPacketSniffer(par_ptrPacketSniffer)
			, m_info(par_info) {}

	public:
		packet_sniffer::PacketSniffer* m_ptrPacketSniffer;
		std::string m_info;
	};

	// Class that connects to a network to monitor, analyse, log, and capture all the network traffic
	class PacketSniffer
	{
	public:
		// Default constructor
		PacketSniffer();
		// Destructor
		~PacketSniffer();

		// Set flag: is PacketSniffer needs to be stopped
		void SetStopFlag(bool par_isNeedStop);
		// Get flag: is PacketSniffer needs to be stopped
		bool GetStopFlag();
		// Check the flag and stop if necessary
		void CheckAndStop();

		// Get list of devices
		pcap_if_t* GetAllDevs();
		// Get active pcap handle
		pcap_t* GetHandle();
		
		// Stop PacketSniffer
		void Stop();

		// Start listening to the selected device/interface
		void StartListening();

		// Get name of the demo interface
		static const std::string& GetDemoInterfaceName() noexcept;
		// Get description of the demo interface
		static const std::string& GetDemoInterfaceDesc() noexcept;
		// Get name and description of the demo interface
		static std::string GetDemoInterfaceFull();

	private:
		// Packet handler with stop check
		void PacketHandler(u_char* par_info, const pcap_pkthdr* par_header, const u_char* par_packet);
		// The static callback function required by pcap_loop
		static void staticPacketHandler(u_char* par_info, const pcap_pkthdr* par_header, const u_char* par_packet);
		// Apply pcap-filter (Berkeley Packet Filter)
		void ApplyFilter(pcap_t* par_handle);

	private:
		// active pcap handle
		pcap_t* m_handle;
		// list of devices
		pcap_if_t* m_alldevs;
		// flag: true - PacketSniffer needs to be stopped; false - no
		std::atomic<bool> m_isNeedStop;

		// name of the demo interface
		static inline const std::string m_demoInterfaceName = "demo0";
		// description of the demo interface
		static inline const std::string m_demoInterfaceDesc = "Demonstration interface";
		// packet time (read from demo files)
		timeval m_prev_ts_FromDemoFile = { 0, 0 };

		// struct for pcap_compile() and pcap_setfilter()
		bpf_program m_fp;

		// struct for Packet handler
		structForPacketHandler m_structForPacketHandler;
		// variable for waiting with a timeout (with the possibility of interruption from another thread)
		interruptible_sleep::InterruptibleSleep m_InterruptibleSleep;

		// packet sniffer packet handler
		packet_sniffer_packet_handler::PacketSnifferPacketHandler m_PacketHandler;

	public:
		// packet sniffer settings
		packet_sniffer_settings::PacketSnifferSettings m_Settings;
	};
}

#endif // !PACKET_SNIFFER_H
