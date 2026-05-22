#pragma once

#include <cstddef>
#include <cstdint>
#include <netinet/in.h>  // For IPPROTO_TCP, IPPROTO_UDP

typedef void *(*MallocFunc)(size_t);
typedef void (*FreeFunc)(void *);

typedef uint32_t ip_addr_t;
typedef uint8_t u8;

 // IPv6 address type (16 bytes = 128 bits)
struct ip_addr6_t
{
    uint8_t addr[16];

    bool operator==(const ip_addr6_t &other) const
    {
        for (int i = 0; i < 16; ++i)
            if (addr[i] != other.addr[i])
                return false;
        return true;
    }

    bool operator<(const ip_addr6_t &other) const
    {
        for (int i = 0; i < 16; ++i)
        {
            if (addr[i] < other.addr[i])
                return true;
            if (addr[i] > other.addr[i])
                return false;
        }
        return false;
    }

    bool is_zero() const
    {
        for (int i = 0; i < 16; ++i)
            if (addr[i] != 0)
                return false;
        return true;
    }

    static ip_addr6_t any()
    {
        return ip_addr6_t{{0}};
    }
};

// IP version type
enum class IpVersion : uint8_t
{
    IPv4 = 4,
    IPv6 = 6
};

// Special values for wildcard matching
constexpr ip_addr_t IP_ANY = 0;
constexpr uint16_t PORT_ANY = 0;
constexpr uint8_t PROTO_ANY = 0;

struct pkt
{
    uint16_t pktLen;
    u8 *data;
};

struct flowDesc
{
    ip_addr_t src;
    ip_addr_t dst;
    ip_addr6_t src6;
    ip_addr6_t dst6;
    uint16_t sport;   // in network byte order
    uint16_t dport;   // in network byte order
    uint8_t ipproto;
    uint32_t appIdx;
    IpVersion ip_version;
};

// Rule filter specification for L3/L4 matching
struct RuleFilter
{
    ip_addr_t src_ip = IP_ANY;      // Source IPv4 (0 = any)
    ip_addr_t src_mask = 0;         // Source IPv4 mask (for subnet matching)
    ip_addr_t dst_ip = IP_ANY;      // Destination IPv4 (0 = any)
    ip_addr_t dst_mask = 0;         // Destination IPv4 mask
    ip_addr6_t src_ip6;             // Source IPv6 (:: = any)
    ip_addr6_t dst_ip6;             // Destination IPv6 (:: = any)
    uint8_t src6_prefix = 0;        // IPv6 source prefix length (0 = any, 128 = exact)
    uint8_t dst6_prefix = 0;        // IPv6 destination prefix length
    uint16_t src_port = PORT_ANY;   // Source port (0 = any), network byte order
    uint16_t dst_port = PORT_ANY;   // Destination port (0 = any), network byte order
    uint8_t ipproto = PROTO_ANY;    // IP protocol (0 = any)
    IpVersion ip_version = IpVersion::IPv4; // IP version (4 or 6)
};

// Maximum SNI length for SSL inspection
constexpr size_t MAX_SNI_LENGTH = 255;

// Maximum HTTP Host length
constexpr size_t MAX_HTTP_HOST_LENGTH = 255;

// Maximum DNS query domain name length
constexpr size_t MAX_DNS_QUERY_LENGTH = 255;

// SSL filter specification
struct SslFilter
{
    char servername[MAX_SNI_LENGTH + 1] = {0};  // SNI to match (empty = no SSL filter)
    bool enabled = false;
};

// HTTP filter specification
struct HttpFilter
{
    char host[MAX_HTTP_HOST_LENGTH + 1] = {0}; // Host header to match
    bool enabled = false;
};

// DNS filter specification
struct DnsFilter
{
    char query_domain[MAX_DNS_QUERY_LENGTH + 1] = {0}; // Domain name to match (e.g., "google.com")
    bool enabled = false;
    bool match_subdomain = true; // Match subdomains (e.g., "www.google.com" matches "google.com")
};

// UDP payload protocol filter (DPI-based)
enum class UdpProtoType : uint8_t
{
    NONE = 0,
    STUN = 1,
    RTP  = 2,
    DTLS = 3,
    TURN = 4,
};

struct UdpPayloadFilter
{
    UdpProtoType proto = UdpProtoType::NONE;
    bool enabled = false;
};

template<typename Allocator> class Classifier;