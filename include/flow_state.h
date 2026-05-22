#pragma once

#include "api_types.h"
#include "flow_types.h"
#include "tcp_reassembly.h"
#include <cstdint>

// Flow state for tracking active connections

struct FlowState
{
    uint32_t matched_app_idx = 0;  // 0 = not yet matched
    bool classification_complete = false;
    bool needs_ssl_inspection = false;
    bool needs_http_inspection = false;
    TcpReassemblyBuffer tcp_buffer;
    char extracted_sni[MAX_SNI_LENGTH + 1] = {0};
    char extracted_http_host[MAX_HTTP_HOST_LENGTH + 1] = {0};
    char extracted_dns_query[MAX_DNS_QUERY_LENGTH + 1] = {0};

    // Original flow direction (for callback)
    ip_addr_t orig_src_ip = 0;
    ip_addr_t orig_dst_ip = 0;
    ip_addr6_t orig_src_ip6;
    ip_addr6_t orig_dst_ip6;
    uint16_t orig_src_port = 0;
    uint16_t orig_dst_port = 0;
    uint8_t orig_ipproto = 0;
    IpVersion orig_ip_version = IpVersion::IPv4;

    // LRU tracking: packet count when this flow was last accessed
    uint64_t last_access_pkt_count = 0;

    FlowState() = default;

    FlowKey self_key; // Store key for O(1) removal from active_flows_
    FlowState *lru_prev = nullptr;
    FlowState *lru_next = nullptr;
};
