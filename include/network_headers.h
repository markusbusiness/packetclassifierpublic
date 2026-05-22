#pragma once

#include "api_types.h"
#include <cstdint>

// Byte order conversion (portable)
inline uint32_t ntohl_portable(uint32_t netlong)
{
    const uint8_t *p = reinterpret_cast<const uint8_t *>(&netlong);
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16)
           | (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

// Network header structures (packed)

#pragma pack(push, 1)

struct IpHeader
{
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    ip_addr_t src_addr;
    ip_addr_t dst_addr;

    uint8_t ihl() const { return (version_ihl & 0x0F) * 4; }
    uint8_t version() const { return (version_ihl >> 4) & 0x0F; }
};

struct TcpHeader
{
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t data_offset_reserved;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;

    uint8_t data_offset() const { return ((data_offset_reserved >> 4) & 0x0F) * 4; }

    static constexpr uint8_t FLAG_SYN = 0x02;
    static constexpr uint8_t FLAG_ACK = 0x10;
    static constexpr uint8_t FLAG_FIN = 0x01;
    static constexpr uint8_t FLAG_RST = 0x04;
};

struct UdpHeader
{
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};

// IPv6 Header (40 bytes fixed)
struct Ipv6Header
{
    uint32_t ver_tc_fl;  // Version (4 bits), Traffic Class (8 bits), Flow Label (20 bits)
    uint16_t payload_len;
    uint8_t next_header;
    uint8_t hop_limit;
    ip_addr6_t src_addr;
    ip_addr6_t dst_addr;

    uint8_t version() const { return (ntohl_portable(ver_tc_fl) >> 28) & 0x0F; }
    uint8_t traffic_class() const { return (ntohl_portable(ver_tc_fl) >> 20) & 0xFF; }
    uint32_t flow_label() const { return ntohl_portable(ver_tc_fl) & 0xFFFFF; }
};

#pragma pack(pop)
