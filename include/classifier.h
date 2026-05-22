#pragma once

constexpr bool kClassifierDebugLogs = false;

#include "flow_state.h"
#include "flow_types.h"
#include "http_parser.h"
#include "ip_reassembly.h"
#include "network_headers.h"
#include "dns_parser.h"
#include "ssl_parser.h"
#include "tcp_reassembly.h"
#include "udp_payload_parser.h"
#include "user_allocator.h"

#include <algorithm>
#include <new>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>


template<typename Allocator> class Classifier
{
private:
    Allocator allocator_;

    using FlowMap = std::unordered_map<FlowKey,
        FlowState,
        FlowKeyHash,
        std::equal_to<FlowKey>,
        typename Allocator::template rebind<std::pair<const FlowKey, FlowState>>::other>;
    using RuleVector = std::vector<RuleData, typename Allocator::template rebind<RuleData>::other>;

    FlowMap active_flows_;
    RuleVector rules_;

    uint32_t next_priority_ = 0; // For RuleOrder::NEXT and RuleOrder::PREV

    // Intrusive doubly-linked list: oldest at head, newest at tail
    FlowState *lru_head_ = nullptr;
    FlowState *lru_tail_ = nullptr;

    void lru_remove(FlowState *s)
    {
        if (s->lru_prev)
            s->lru_prev->lru_next = s->lru_next;
        else
            lru_head_ = s->lru_next;
        if (s->lru_next)
            s->lru_next->lru_prev = s->lru_prev;
        else
            lru_tail_ = s->lru_prev;
        s->lru_prev = s->lru_next = nullptr;
    }

    void lru_push_back(FlowState *s)
    {
        s->lru_prev = lru_tail_;
        s->lru_next = nullptr;
        if (lru_tail_)
            lru_tail_->lru_next = s;
        else
            lru_head_ = s;
        lru_tail_ = s;
    }
    void (*derived_filter_callback_)(flowDesc const &desc) = nullptr;

    IpReassembler<Allocator> ip_reassembler_;

    // Packet counter for LRU eviction
    uint64_t packet_counter_ = 0;
    size_t max_active_flows_ = 100000;        // Max number of active flows
    uint64_t cleanup_interval_pkts_ = 10000;  // Check for cleanup every N packets
    uint64_t cleanup_countdown_ = 10000;      // Countdown to next cleanup check

    // LRU eviction helper
    void evictOldestFlows(size_t count);

    // Helper methods
    bool matchL3L4(const RuleFilter &filter, const FlowKey &key) const;
    bool matchIpv6Prefix(const ip_addr6_t &addr, const ip_addr6_t &prefix, uint8_t prefix_len) const;
    bool matchSsl(const SslFilter &filter, const char *sni) const;
    bool matchHttp(const HttpFilter &filter, const char *host) const;
    bool matchDns(const DnsFilter &filter, const char *query) const;
    bool matchUdpPayload(const UdpPayloadFilter &filter, UdpAppProto detected) const;
    uint32_t findMatchingRule(const FlowKey &key, const char *sni, const char *http_host,
        const char *dns_query, UdpAppProto udp_proto = UdpAppProto::UNKNOWN) const;
    void invokeCallback(const FlowState &state);

    // Packet parsing
    bool parsePacket(const pkt *packet, FlowKey &key_out, const uint8_t *&payload_out, size_t &payload_len_out,
        const TcpHeader *&tcp_hdr_out) const;

public:
    Classifier(MallocFunc mallocFunc, FreeFunc freeFunc);
    Classifier(const Classifier &) = delete;
    Classifier &operator=(const Classifier &) = delete;
    ~Classifier() = default;

    void init();
    bool addRule(uint32_t appIdx,
        const RuleFilter &l3l4Filter,
        const SslFilter &sslFilter = SslFilter{},
        const HttpFilter &httpFilter = HttpFilter{},
        const UdpPayloadFilter &udpPayloadFilter = UdpPayloadFilter{},
        const DnsFilter &dnsFilter = DnsFilter{});
    bool addRule(uint32_t appIdx,
        const RuleFilter &l3l4Filter,
        const SslFilter &sslFilter,
        const HttpFilter &httpFilter,
        const UdpPayloadFilter &udpPayloadFilter,
        const DnsFilter &dnsFilter,
        RuleOrder order);
    bool addRule(uint32_t appIdx,
        const RuleFilter &l3l4Filter,
        const SslFilter &sslFilter,
        const HttpFilter &httpFilter,
        const UdpPayloadFilter &udpPayloadFilter,
        const DnsFilter &dnsFilter,
        uint32_t priority);
    void removeRule(uint32_t appIdx);
    void setDerivedFilterCallback(void (*callback)(flowDesc const &desc));
    void processPackets(size_t nPackets, pkt const *const *pkts, uint32_t **results);

    // Configuration for flow eviction
    void setMaxActiveFlows(size_t maxFlows) { max_active_flows_ = maxFlows; }
    void setCleanupInterval(uint64_t packets) { cleanup_interval_pkts_ = packets; cleanup_countdown_ = packets; }
    size_t getActiveFlowCount() const { return active_flows_.size(); }
    uint64_t getPacketCounter() const { return packet_counter_; }
};

template<typename Allocator>
Classifier<Allocator>::Classifier(MallocFunc mallocFunc, FreeFunc freeFunc)
    : allocator_(mallocFunc, freeFunc),
      active_flows_(typename Allocator::template rebind<std::pair<const FlowKey, FlowState>>::other(
          allocator_)),
      rules_(typename Allocator::template rebind<RuleData>::other(allocator_)),
      ip_reassembler_(allocator_)
{
}

template<typename Allocator> void Classifier<Allocator>::init()
{
    rules_.clear();
    active_flows_.clear();
    lru_head_ = lru_tail_ = nullptr;
    derived_filter_callback_ = nullptr;
    next_priority_ = 0;
    packet_counter_ = 0;
    ip_reassembler_.cleanup(0);
}

template<typename Allocator> void Classifier<Allocator>::evictOldestFlows(size_t count)
{
    if (!lru_head_ || count == 0)
        return;

    size_t removed = 0;
    while (removed < count && lru_head_)
    {
        FlowState *to_remove = lru_head_;
        FlowKey key = to_remove->self_key;
        lru_remove(to_remove);
        active_flows_.erase(key);
        ++removed;
    }
}

template<typename Allocator>
bool Classifier<Allocator>::addRule(uint32_t appIdx,
    const RuleFilter &l3l4Filter,
    const SslFilter &sslFilter,
    const HttpFilter &httpFilter,
    const UdpPayloadFilter &udpPayloadFilter,
    const DnsFilter &dnsFilter)
{
    return addRule(appIdx, l3l4Filter, sslFilter, httpFilter, udpPayloadFilter, dnsFilter, RuleOrder::LAST);
}

template<typename Allocator>
bool Classifier<Allocator>::addRule(uint32_t appIdx,
    const RuleFilter &l3l4Filter,
    const SslFilter &sslFilter,
    const HttpFilter &httpFilter,
    const UdpPayloadFilter &udpPayloadFilter,
    const DnsFilter &dnsFilter,
    RuleOrder order)
{
    if (appIdx == 0)
        return false;

    // Check for duplicate appIdx
    if (std::any_of(rules_.begin(), rules_.end(), [appIdx](const RuleData &r) {
            return r.app_idx == appIdx;
        }))
    {
        return false;
    }

    uint32_t priority;
    switch (order)
    {
    case RuleOrder::FIRST:
        // Find minimum priority and use one less
        priority = rules_.empty() ? 0 : (rules_[0].priority > 0 ? rules_[0].priority - 1 : 0);
        break;
    case RuleOrder::LAST:
        // Find maximum priority and use one more
        priority = rules_.empty() ? 0 : (rules_.back().priority + 1);
        break;
    case RuleOrder::NEXT:
        // Use next sequential priority
        priority = next_priority_++;
        break;
    case RuleOrder::PREV:
        // Use previous priority (before last added)
        priority = (next_priority_ > 0) ? --next_priority_ : 0;
        break;
    default:
        priority = next_priority_++;
        break;
    }

    RuleData new_rule{appIdx, priority, l3l4Filter, sslFilter, httpFilter, udpPayloadFilter, dnsFilter};

    // Insert rule at appropriate position based on priority
    auto it = std::lower_bound(
        rules_.begin(), rules_.end(), new_rule, [](const RuleData &a, const RuleData &b) {
            return a.priority < b.priority;
        });
    rules_.insert(it, new_rule);

    return true;
}

template<typename Allocator>
bool Classifier<Allocator>::addRule(uint32_t appIdx,
    const RuleFilter &l3l4Filter,
    const SslFilter &sslFilter,
    const HttpFilter &httpFilter,
    const UdpPayloadFilter &udpPayloadFilter,
    const DnsFilter &dnsFilter,
    uint32_t priority)
{
    if (appIdx == 0)
        return false;

    // Check for duplicate appIdx
    if (std::any_of(rules_.begin(), rules_.end(), [appIdx](const RuleData &r) { return r.app_idx == appIdx; }))
    {
        return false;
    }

    RuleData new_rule{appIdx, priority, l3l4Filter, sslFilter, httpFilter, udpPayloadFilter, dnsFilter};

    // Insert rule at appropriate position based on priority
    auto it = std::lower_bound(
        rules_.begin(), rules_.end(), new_rule, [](const RuleData &a, const RuleData &b) {
            return a.priority < b.priority;
        });
    rules_.insert(it, new_rule);

    return true;
}

template<typename Allocator> void Classifier<Allocator>::removeRule(uint32_t appIdx)
{
    rules_.erase(
        std::remove_if(rules_.begin(), rules_.end(), [appIdx](const RuleData &r) { return r.app_idx == appIdx; }),
        rules_.end());
}

template<typename Allocator>
void Classifier<Allocator>::setDerivedFilterCallback(void (*callback)(flowDesc const &desc))
{
    derived_filter_callback_ = callback;
}

template<typename Allocator>
bool Classifier<Allocator>::matchL3L4(const RuleFilter &filter, const FlowKey &key) const
{
    // IP version check
    if (filter.ip_version != key.ip_version)
        return false;

    // Protocol check
    if (filter.ipproto != PROTO_ANY && filter.ipproto != key.ipproto)
        return false;

    if (key.ip_version == IpVersion::IPv4)
    {
        // Source IPv4 check (with mask)
        if (filter.src_ip != IP_ANY)
        {
            ip_addr_t mask = filter.src_mask ? filter.src_mask : 0xFFFFFFFF;
            if ((key.src_ip & mask) != (filter.src_ip & mask))
                return false;
        }

        // Destination IPv4 check (with mask)
        if (filter.dst_ip != IP_ANY)
        {
            ip_addr_t mask = filter.dst_mask ? filter.dst_mask : 0xFFFFFFFF;
            if ((key.dst_ip & mask) != (filter.dst_ip & mask))
                return false;
        }
    }
    else // IPv6
    {
        // Source IPv6 check (with prefix)
        // If prefix is 0 or address is zero, match any (like IPv4 IP_ANY)
        if (!filter.src_ip6.is_zero() && filter.src6_prefix > 0)
        {
            uint8_t prefix_len = filter.src6_prefix > 128 ? 128 : filter.src6_prefix;
            if (!matchIpv6Prefix(key.src_ip6, filter.src_ip6, prefix_len))
                return false;
        }

        // Destination IPv6 check (with prefix)
        if (!filter.dst_ip6.is_zero() && filter.dst6_prefix > 0)
        {
            uint8_t prefix_len = filter.dst6_prefix > 128 ? 128 : filter.dst6_prefix;
            if (!matchIpv6Prefix(key.dst_ip6, filter.dst_ip6, prefix_len))
                return false;
        }
    }

    // Port checks (only for TCP/UDP)
    if (key.ipproto == IPPROTO_TCP || key.ipproto == IPPROTO_UDP)
    {
        if (filter.src_port != PORT_ANY && filter.src_port != key.src_port)
            return false;
        if (filter.dst_port != PORT_ANY && filter.dst_port != key.dst_port)
            return false;
    }

    return true;
}

template<typename Allocator>
bool Classifier<Allocator>::matchIpv6Prefix(const ip_addr6_t &addr, const ip_addr6_t &prefix, uint8_t prefix_len) const
{
    if (prefix_len == 0)
        return true;
    if (prefix_len > 128)
        prefix_len = 128;

    // Compare full bytes first
    uint8_t full_bytes = prefix_len / 8;
    for (uint8_t i = 0; i < full_bytes; ++i)
    {
        if (addr.addr[i] != prefix.addr[i])
            return false;
    }

    // Compare remaining bits
    uint8_t remaining_bits = prefix_len % 8;
    if (remaining_bits > 0)
    {
        uint8_t mask = 0xFF << (8 - remaining_bits);
        if ((addr.addr[full_bytes] & mask) != (prefix.addr[full_bytes] & mask))
            return false;
    }

    return true;
}

template<typename Allocator>
bool Classifier<Allocator>::matchSsl(const SslFilter &filter, const char *sni) const
{
    if (!filter.enabled)
        return true;  // No SSL filter = match

    if (!sni || sni[0] == '\0')
        return false;  // SSL filter enabled but no SNI extracted

    // Simple substring match (can be extended to wildcard/regex)
    return std::strstr(sni, filter.servername) != nullptr;
}

template<typename Allocator>
bool Classifier<Allocator>::matchHttp(const HttpFilter &filter, const char *host) const
{
    if (!filter.enabled)
        return true; // No HTTP filter = match

    if (!host || host[0] == '\0')
        return false; // HTTP filter enabled but no Host extracted

    // Simple substring match
    return std::strstr(host, filter.host) != nullptr;
}

template<typename Allocator>
bool Classifier<Allocator>::matchDns(const DnsFilter &filter, const char *query) const
{
    if (!filter.enabled)
        return true; // No DNS filter = match

    if (!query || query[0] == '\0')
        return false; // DNS filter enabled but no query extracted

    // Use the dns_parser::matchDnsQuery with subdomain matching option
    return dns_parser::matchDnsQuery(query, filter.query_domain, filter.match_subdomain);
}

template<typename Allocator>
bool Classifier<Allocator>::matchUdpPayload(const UdpPayloadFilter &filter, UdpAppProto detected) const
{
    if (!filter.enabled)
        return true; // No UDP payload filter = match

    if (detected == UdpAppProto::UNKNOWN)
        return false;

    // Map UdpProtoType (rule) to UdpAppProto (detected)
    switch (filter.proto)
    {
    case UdpProtoType::STUN: return detected == UdpAppProto::STUN;
    case UdpProtoType::RTP:  return detected == UdpAppProto::RTP;
    case UdpProtoType::DTLS: return detected == UdpAppProto::DTLS;
    case UdpProtoType::TURN: return detected == UdpAppProto::TURN;
    default: return false;
    }
}

template<typename Allocator>
uint32_t Classifier<Allocator>::findMatchingRule(
    const FlowKey &key, const char *sni, const char *http_host,
    const char *dns_query, UdpAppProto udp_proto) const
{
    // Rules are ordered by priority (first match wins)
    for (const auto &rule : rules_)
    {
        if (!matchL3L4(rule.l3l4_filter, key))
            continue;
        if (!matchSsl(rule.ssl_filter, sni))
            continue;
        if (!matchHttp(rule.http_filter, http_host))
            continue;
        if (!matchDns(rule.dns_filter, dns_query))
            continue;
        if (!matchUdpPayload(rule.udp_payload_filter, udp_proto))
            continue;

        return rule.app_idx;
    }

    return 0;
}

template<typename Allocator> void Classifier<Allocator>::invokeCallback(const FlowState &state)
{
    if (derived_filter_callback_ && state.matched_app_idx != 0)
    {
        flowDesc desc;
        desc.src = state.orig_src_ip;
        desc.dst = state.orig_dst_ip;
        desc.src6 = state.orig_src_ip6;
        desc.dst6 = state.orig_dst_ip6;
        desc.sport = state.orig_src_port;
        desc.dport = state.orig_dst_port;
        desc.ipproto = state.orig_ipproto;
        desc.appIdx = state.matched_app_idx;
        desc.ip_version = state.orig_ip_version;
        derived_filter_callback_(desc);
    }
}

template<typename Allocator>
bool Classifier<Allocator>::parsePacket(const pkt *packet, FlowKey &key_out, const uint8_t *&payload_out,
    size_t &payload_len_out, const TcpHeader *&tcp_hdr_out) const
{
    tcp_hdr_out = nullptr;
    payload_out = nullptr;
    payload_len_out = 0;

    if (!packet || !packet->data || packet->pktLen < 20)
        return false;

    uint8_t version = (packet->data[0] >> 4) & 0x0F;

    if (version == 4)
    {
        // IPv4 parsing
        if (packet->pktLen < sizeof(IpHeader))
            return false;

        const auto *ip_hdr = reinterpret_cast<const IpHeader *>(packet->data);

        uint8_t ip_hdr_len = ip_hdr->ihl();
        if (ip_hdr_len < 20 || packet->pktLen < ip_hdr_len)
            return false;

        key_out.ip_version = IpVersion::IPv4;
        key_out.src_ip = ip_hdr->src_addr;
        key_out.dst_ip = ip_hdr->dst_addr;
        key_out.ipproto = ip_hdr->protocol;
        key_out.src_port = 0;
        key_out.dst_port = 0;

        const uint8_t *l4_data = packet->data + ip_hdr_len;
        size_t l4_len = packet->pktLen - ip_hdr_len;

        if (ip_hdr->protocol == IPPROTO_TCP)
        {
            if (l4_len < sizeof(TcpHeader))
                return false;

            const auto *tcp_hdr = reinterpret_cast<const TcpHeader *>(l4_data);
            key_out.src_port = tcp_hdr->src_port;
            key_out.dst_port = tcp_hdr->dst_port;
            tcp_hdr_out = tcp_hdr;

            uint8_t tcp_hdr_len = tcp_hdr->data_offset();
            if (tcp_hdr_len < 20 || l4_len < tcp_hdr_len)
                return true;

            payload_out = l4_data + tcp_hdr_len;
            payload_len_out = l4_len - tcp_hdr_len;
        }
        else if (ip_hdr->protocol == IPPROTO_UDP)
        {
            if (l4_len < sizeof(UdpHeader))
                return false;

            const auto *udp_hdr = reinterpret_cast<const UdpHeader *>(l4_data);
            key_out.src_port = udp_hdr->src_port;
            key_out.dst_port = udp_hdr->dst_port;

            payload_out = l4_data + sizeof(UdpHeader);
            payload_len_out = l4_len - sizeof(UdpHeader);
        }

        return true;
    }
    else if (version == 6)
    {
        // IPv6 parsing
        if (packet->pktLen < sizeof(Ipv6Header))
            return false;

        const auto *ip6_hdr = reinterpret_cast<const Ipv6Header *>(packet->data);

        key_out.ip_version = IpVersion::IPv6;
        key_out.src_ip6 = ip6_hdr->src_addr;
        key_out.dst_ip6 = ip6_hdr->dst_addr;
        key_out.src_port = 0;
        key_out.dst_port = 0;
        key_out.src_ip = 0;
        key_out.dst_ip = 0;

        // Walk IPv6 extension headers to find TCP/UDP
        uint8_t next_hdr = ip6_hdr->next_header;
        const uint8_t *pos = packet->data + 40;
        const uint8_t *pkt_end = packet->data + packet->pktLen;

        while (pos < pkt_end)
        {
            if (next_hdr == IPPROTO_TCP || next_hdr == IPPROTO_UDP)
                break;

            // Extension headers with standard Next Header + Len format
            // 0=HopByHop, 43=Routing, 60=DestOpts, 135=MobilityHeader
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60 || next_hdr == 135)
            {
                if (pos + 2 > pkt_end) return false;
                next_hdr = pos[0];
                uint16_t ext_len = static_cast<uint16_t>((pos[1] + 1) * 8);
                pos += ext_len;
            }
            else if (next_hdr == 44) // Fragment header (8 bytes fixed)
            {
                if (pos + 8 > pkt_end) return false;
                next_hdr = pos[0];
                pos += 8;
            }
            else
            {
                break; // Unknown/upper-layer header
            }
        }

        key_out.ipproto = next_hdr;

        if (pos >= pkt_end)
            return (next_hdr != IPPROTO_TCP && next_hdr != IPPROTO_UDP);

        size_t l4_len = static_cast<size_t>(pkt_end - pos);

        if (next_hdr == IPPROTO_TCP)
        {
            if (l4_len < sizeof(TcpHeader))
                return false;

            const auto *tcp_hdr = reinterpret_cast<const TcpHeader *>(pos);
            key_out.src_port = tcp_hdr->src_port;
            key_out.dst_port = tcp_hdr->dst_port;
            tcp_hdr_out = tcp_hdr;

            uint8_t tcp_hdr_len = tcp_hdr->data_offset();
            if (tcp_hdr_len < 20 || l4_len < tcp_hdr_len)
                return true;

            payload_out = pos + tcp_hdr_len;
            payload_len_out = l4_len - tcp_hdr_len;
        }
        else if (next_hdr == IPPROTO_UDP)
        {
            if (l4_len < sizeof(UdpHeader))
                return false;

            const auto *udp_hdr = reinterpret_cast<const UdpHeader *>(pos);
            key_out.src_port = udp_hdr->src_port;
            key_out.dst_port = udp_hdr->dst_port;

            payload_out = pos + sizeof(UdpHeader);
            payload_len_out = l4_len - sizeof(UdpHeader);
        }

        return true;
    }

    return false; // Unsupported IP version
}

template<typename Allocator>
void Classifier<Allocator>::processPackets(
    size_t nPackets, pkt const *const *pkts, uint32_t **results)
{
    for (size_t i = 0; i < nPackets; ++i)
    {
        packet_counter_++;

        if (--cleanup_countdown_ == 0)
        {
            cleanup_countdown_ = cleanup_interval_pkts_;
            if (active_flows_.size() > max_active_flows_)
                evictOldestFlows(active_flows_.size() - max_active_flows_ + max_active_flows_ / 10);
            ip_reassembler_.cleanup(packet_counter_);
        }

        const pkt *packet = pkts[i];
        pkt reassembled_pkt = {0, nullptr};
        bool is_allocated = false;

        // 1. IP REASSEMBLY
        if (!ip_reassembler_.processPacket(*packet, reassembled_pkt, is_allocated, packet_counter_))
        {
            if constexpr (kClassifierDebugLogs)
                printf(
                    "[DEBUG] Pkt %lu: IP Fragment stored in buffer. (Res: 0)\n", packet_counter_);
            (*results)[i] = 0;
            continue;
        }

        const pkt *current_pkt = is_allocated ? &reassembled_pkt : packet;

        // 2. PARSE L4
        FlowKey key;
        const uint8_t *payload = nullptr;
        size_t payload_len = 0;
        const TcpHeader *tcp_hdr = nullptr;

        if (!parsePacket(current_pkt, key, payload, payload_len, tcp_hdr))
        {
            if constexpr (kClassifierDebugLogs)
                printf("[DEBUG] Pkt %lu: L4 Parse Failed.\n", packet_counter_);
            if (is_allocated)
                allocator_.deallocate(reassembled_pkt.data, reassembled_pkt.pktLen);
            (*results)[i] = 0;
            continue;
        }

        // 3. FLOW LOOKUP
        FlowKey canonical_key = key.canonical();
        auto it = active_flows_.find(canonical_key);
        if (it == active_flows_.end())
        {
            FlowState new_state;
            new_state.orig_src_ip = key.src_ip;
            new_state.orig_dst_ip = key.dst_ip;
            new_state.orig_src_ip6 = key.src_ip6;
            new_state.orig_dst_ip6 = key.dst_ip6;
            new_state.orig_src_port = key.src_port;
            new_state.orig_dst_port = key.dst_port;
            new_state.orig_ipproto = key.ipproto;
            new_state.orig_ip_version = key.ip_version;
            new_state.last_access_pkt_count = packet_counter_;
            if (key.ipproto == IPPROTO_TCP)
            {
                new_state.needs_ssl_inspection = true;
                new_state.tcp_buffer.direction_established = false;
            }
            it = active_flows_.emplace(canonical_key, new_state).first;
            // Add to LRU tail (newest)
            it->second.self_key = canonical_key;
            lru_push_back(&it->second);
        }
        else
        {
            FlowState &state = it->second;
            // Update LRU: move to tail (newest)
            if (state.lru_prev || state.lru_next || lru_head_ == &state)
            {
                lru_remove(&state);
            }
            state.last_access_pkt_count = packet_counter_;
            lru_push_back(&state);
        }

        FlowState &state = it->second;

        if (state.classification_complete)
        {
            (*results)[i] = state.matched_app_idx;
            if (is_allocated)
                allocator_.deallocate(reassembled_pkt.data, reassembled_pkt.pktLen);
            continue;
        }

        // 4. TCP REASSEMBLY & SNI
        if (key.ipproto == IPPROTO_TCP && tcp_hdr)
        {
            // Fast path: if no DPI filter needed, match immediately on L3/L4 only
            uint32_t quick_match = findMatchingRule(key, nullptr, nullptr, nullptr);
            if (quick_match != 0)
            {
                state.matched_app_idx = quick_match;
                state.classification_complete = true;
                invokeCallback(state);
                (*results)[i] = state.matched_app_idx;
                if (is_allocated)
                    allocator_.deallocate(reassembled_pkt.data, reassembled_pkt.pktLen);
                continue;
            }

            TcpReassemblyBuffer &tcp_buf = state.tcp_buffer;
            if (!tcp_buf.direction_established)
            {
                tcp_buf.client_ip = key.src_ip;
                tcp_buf.client_ip6 = key.src_ip6;
                tcp_buf.client_port = key.src_port;
                tcp_buf.direction_established = true;
            }

            bool is_client = (key.ip_version == IpVersion::IPv6)
                ? (key.src_ip6 == tcp_buf.client_ip6 && key.src_port == tcp_buf.client_port)
                : (key.src_ip == tcp_buf.client_ip && key.src_port == tcp_buf.client_port);
            TcpDirectionBuffer &dir_buf =
                is_client ? tcp_buf.client_to_server : tcp_buf.server_to_client;

            uint32_t seq = ntohl_portable(tcp_hdr->seq_num);
            if (tcp_hdr->flags & TcpHeader::FLAG_SYN)
            {
                dir_buf.initWithSyn(seq);
                if constexpr (kClassifierDebugLogs)
                    printf(
                        "[DEBUG] TCP SYN: Seq=%u, Expected Next=%u\n", seq, dir_buf.expected_seq);
            }
            else if (payload_len > 0)
            {
                dir_buf.addSegment(seq, payload, payload_len);
                dir_buf.tryMergeOooSegments();
                if constexpr (kClassifierDebugLogs)
                {
                    printf(
                        "[DEBUG] TCP Data: Seq=%u, Len=%zu, Expected Now=%u, Reassembled Len=%zu\n",
                        seq,
                        payload_len,
                        dir_buf.expected_seq,
                        dir_buf.reassembled_len);
                }
            }

            if (state.needs_ssl_inspection && is_client && dir_buf.reassembled_len > 0)
            {
                // Hex dump for TLS structure analysis
                if constexpr (kClassifierDebugLogs)
                {
                    printf("[DEBUG] TLS Buffer (%zu bytes): ", dir_buf.reassembled_len);
                    for (size_t b = 0;
                        b < (dir_buf.reassembled_len < 32 ? dir_buf.reassembled_len : 32);
                        ++b)
                        printf("%02X ", dir_buf.reassembled_data[b]);
                    printf("\n");
                }

                if (ssl_parser::extractSni(dir_buf.reassembled_data,
                        dir_buf.reassembled_len,
                        state.extracted_sni,
                        MAX_SNI_LENGTH))
                {
                    if constexpr (kClassifierDebugLogs)
                        printf("[DEBUG] SUCCESS: SNI '%s' matched!\n", state.extracted_sni);
                    state.matched_app_idx = findMatchingRule(key, state.extracted_sni, nullptr, nullptr);
                    state.classification_complete = true;
                    invokeCallback(state);
                }
                else
                {
                    // Fallback: if not TLS, try STUN then HTTP
                    if (dir_buf.reassembled_data[0] != 0x16 && dir_buf.reassembled_len >= 5)
                    {
                        if constexpr (kClassifierDebugLogs)
                            printf(
                                "[DEBUG] Not TLS Handshake (Byte 0 = %02X). Trying STUN/HTTP...\n",
                                dir_buf.reassembled_data[0]);
                        state.needs_ssl_inspection = false;

                        // Try STUN detection on TCP payload
                        UdpAppProto tcp_dpi = udp_payload::detect(
                            dir_buf.reassembled_data, dir_buf.reassembled_len);
                        if (tcp_dpi != UdpAppProto::UNKNOWN)
                        {
                            const char *proto_names[] = {"UNKNOWN", "STUN", "RTP", "DTLS", "TURN"};
                            if constexpr (kClassifierDebugLogs)
                                printf("[DEBUG] TCP DPI: detected %s in TCP stream\n",
                                    proto_names[static_cast<int>(tcp_dpi)]);
                            state.matched_app_idx =
                                findMatchingRule(key, nullptr, nullptr, nullptr, tcp_dpi);
                            state.classification_complete = true;
                            if (state.matched_app_idx != 0)
                                invokeCallback(state);
                        }
                        else
                        {
                            // Try HTTP parsing
                            HttpInfo httpInfo;
                            if (parseHttpRequest(
                                    dir_buf.reassembled_data, dir_buf.reassembled_len, httpInfo)
                                && httpInfo.host[0] != '\0')
                            {
                                std::strncpy(
                                    state.extracted_http_host, httpInfo.host, MAX_HTTP_HOST_LENGTH);
                                if constexpr (kClassifierDebugLogs)
                                    printf("[DEBUG] HTTP Host: '%s', Method: %s, URI: %.30s\n",
                                        httpInfo.host,
                                        httpInfo.method,
                                        httpInfo.uri);
                            }

                            state.matched_app_idx =
                                findMatchingRule(key, nullptr, state.extracted_http_host, nullptr);
                            state.classification_complete = true;
                            if (state.matched_app_idx != 0)
                                invokeCallback(state);
                        }
                    }
                }
            }
        }
        else if (key.ipproto == IPPROTO_UDP)
        {
            // UDP payload-based DPI detection
            UdpAppProto udp_proto = UdpAppProto::UNKNOWN;
            char extracted_dns[MAX_DNS_QUERY_LENGTH + 1] = {0};
            bool dns_extracted = false;

            if (payload && payload_len > 0)
            {
                // Check if this is DNS traffic (port 53)
                if (key.dst_port == htons(53) || key.src_port == htons(53))
                {
                    if (dns_parser::extractDnsQuery(payload, payload_len, extracted_dns, MAX_DNS_QUERY_LENGTH))
                    {
                        dns_extracted = true;
                        std::strncpy(state.extracted_dns_query, extracted_dns, MAX_DNS_QUERY_LENGTH);
                        if constexpr (kClassifierDebugLogs)
                            printf("[DEBUG] DNS query: '%s'\n", extracted_dns);
                    }
                }

                // Detect UDP protocols (STUN, RTP, DTLS, TURN)
                udp_proto = udp_payload::detect(payload, payload_len);
                if (udp_proto != UdpAppProto::UNKNOWN)
                {
                    if constexpr (kClassifierDebugLogs)
                    {
                        const char *proto_names[] = {"UNKNOWN", "STUN", "RTP", "DTLS", "TURN"};
                        printf("[DEBUG] UDP DPI: detected %s (payload %zu bytes)\n",
                            proto_names[static_cast<int>(udp_proto)],
                            payload_len);
                    }
                }
            }

            state.matched_app_idx = findMatchingRule(key, nullptr, nullptr,
                dns_extracted ? state.extracted_dns_query : nullptr, udp_proto);
            state.classification_complete = true;
            if (state.matched_app_idx != 0)
                invokeCallback(state);
        }

        (*results)[i] = state.matched_app_idx;

        if (is_allocated)
        {
            allocator_.deallocate(reassembled_pkt.data, reassembled_pkt.pktLen);
        }
    }
}
// Factory 

template<typename Allocator>
Classifier<Allocator> &createInstance(MallocFunc mallocFunc, FreeFunc freeFunc)
{
    if (!mallocFunc || !freeFunc)
    {
        throw std::invalid_argument("mallocFunc and freeFunc must not be null.");
    }

    using InstanceType = Classifier<Allocator>;
    void *raw_mem = mallocFunc(sizeof(InstanceType));
    if (!raw_mem)
    {
        throw std::bad_alloc();
    }

    InstanceType *instance_ptr = new (raw_mem) InstanceType(mallocFunc, freeFunc);

    return *instance_ptr;
}

template<typename Allocator> void destroyInstance(Classifier<Allocator> &instance, FreeFunc freeFunc)
{
    instance.~Classifier();
    freeFunc(&instance);
}
