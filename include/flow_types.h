#pragma once

#include "api_types.h"
#include <cstdint>
#include <functional>

// Rule insertion order enum
enum class RuleOrder : uint32_t
{
    FIRST = 0, // Insert at beginning (highest priority)
    LAST,      // Insert at end (default)
    NEXT,      // Insert after last added rule
    PREV       // Insert before last added rule
};

// Flow key for tracking connections

struct FlowKey
{
    ip_addr_t src_ip = 0;
    ip_addr_t dst_ip = 0;
    ip_addr6_t src_ip6;
    ip_addr6_t dst_ip6;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t ipproto = 0;
    IpVersion ip_version = IpVersion::IPv4;

    // Create canonical form (smaller IP first) for bidirectional flow matching
    FlowKey canonical() const
    {
        if (ip_version == IpVersion::IPv4)
        {
            if (src_ip < dst_ip || (src_ip == dst_ip && src_port < dst_port))
                return *this;
            FlowKey k;
            k.src_ip = dst_ip; k.dst_ip = src_ip;
            k.src_port = dst_port; k.dst_port = src_port;
            k.ipproto = ipproto; k.ip_version = ip_version;
            return k;
        }
        else
        {
            if (src_ip6 < dst_ip6 || (src_ip6 == dst_ip6 && src_port < dst_port))
                return *this;
            FlowKey k;
            k.src_ip6 = dst_ip6; k.dst_ip6 = src_ip6;
            k.src_port = dst_port; k.dst_port = src_port;
            k.ipproto = ipproto; k.ip_version = ip_version;
            return k;
        }
    }

    bool operator==(const FlowKey &other) const
    {
        if (ip_version != other.ip_version || ipproto != other.ipproto)
            return false;
        if (ip_version == IpVersion::IPv4)
            return src_ip == other.src_ip && dst_ip == other.dst_ip
                   && src_port == other.src_port && dst_port == other.dst_port;
        else
            return src_ip6 == other.src_ip6 && dst_ip6 == other.dst_ip6
                   && src_port == other.src_port && dst_port == other.dst_port;
    }
};

struct FlowKeyHash
{
    size_t operator()(const FlowKey &k) const
    {
        size_t h = std::hash<uint32_t>{}(static_cast<uint32_t>(k.ipproto));
        h ^= std::hash<uint8_t>{}(static_cast<uint8_t>(k.ip_version)) + 0x9e3779b9 + (h << 6) + (h >> 2);

        if (k.ip_version == IpVersion::IPv4)
        {
            h ^= std::hash<ip_addr_t>{}(k.src_ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
            h ^= std::hash<ip_addr_t>{}(k.dst_ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
        }
        else
        {
            // Hash IPv6 addresses (128 bits) by combining 4x32-bit chunks
            const uint32_t *src32 = reinterpret_cast<const uint32_t*>(k.src_ip6.addr);
            const uint32_t *dst32 = reinterpret_cast<const uint32_t*>(k.dst_ip6.addr);
            for (int i = 0; i < 4; ++i)
            {
                h ^= std::hash<uint32_t>{}(src32[i]) + 0x9e3779b9 + (h << 6) + (h >> 2);
                h ^= std::hash<uint32_t>{}(dst32[i]) + 0x9e3779b9 + (h << 6) + (h >> 2);
            }
        }
        h ^= std::hash<uint16_t>{}(k.src_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(k.dst_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h;
    }
};

// Rule data structure

struct RuleData
{
    uint32_t app_idx;
    uint32_t priority; // Priority for rule ordering (lower = higher priority)
    RuleFilter l3l4_filter;
    SslFilter ssl_filter;
    HttpFilter http_filter;
    UdpPayloadFilter udp_payload_filter;
    DnsFilter dns_filter;
};
