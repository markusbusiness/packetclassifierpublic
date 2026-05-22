#pragma once

#include <cstdint>
#include <cstring>

// DNS parsing helpers

namespace dns_parser
{

// DNS header structure (12 bytes)
struct DnsHeader
{
    uint16_t transaction_id;
    uint16_t flags;
    uint16_t questions;
    uint16_t answer_rrs;
    uint16_t authority_rrs;
    uint16_t additional_rrs;
};

inline uint16_t ntohs_uint16(const uint8_t *data)
{
    return (static_cast<uint16_t>(data[0]) << 8) | data[1];
}

// Parse DNS name from packet (handles compression pointers)
// Returns number of bytes consumed from the packet, or 0 on error
// Output: null-terminated domain name in name_out
inline size_t parseDnsName(const uint8_t *packet_start,
    size_t packet_len,
    size_t offset,
    char *name_out,
    size_t name_max_len,
    int recursion_depth = 0)
{
    if (recursion_depth > 5)
        return 0; // Prevent infinite loops from malformed packets

    size_t pos = offset;
    size_t name_pos = 0;
    bool first_label = true;

    while (pos < packet_len)
    {
        uint8_t len = packet_start[pos];

        if (len == 0)
        {
            // End of name
            if (name_pos < name_max_len)
                name_out[name_pos] = '\0';
            return pos - offset + 1; // +1 for the zero byte
        }

        if ((len & 0xC0) == 0xC0)
        {
            // Compression pointer: 11xxxxxx xxxxxxxx
            if (pos + 1 >= packet_len)
                return 0;

            uint16_t ptr_offset = ((len & 0x3F) << 8) | packet_start[pos + 1];

            // Recursively parse the compressed name
            char compressed_name[256];
            if (!parseDnsName(packet_start, packet_len, ptr_offset, compressed_name, sizeof(compressed_name), recursion_depth + 1))
                return 0;

            // Append compressed part to current name
            size_t compressed_len = std::strlen(compressed_name);
            if (name_pos > 0 && name_pos < name_max_len)
                name_out[name_pos++] = '.';

            if (name_pos + compressed_len >= name_max_len)
                compressed_len = name_max_len - name_pos - 1;

            std::memcpy(name_out + name_pos, compressed_name, compressed_len);
            name_pos += compressed_len;

            if (name_pos < name_max_len)
                name_out[name_pos] = '\0';

            return pos - offset + 2; // +2 for the 2-byte pointer
        }

        // Normal label: length byte followed by label bytes
        pos++;

        if (pos + len > packet_len)
            return 0;

        // Add dot separator between labels (but not at the start)
        if (!first_label && name_pos < name_max_len)
            name_out[name_pos++] = '.';
        first_label = false;

        // Copy label bytes
        for (size_t i = 0; i < len && name_pos < name_max_len - 1; i++)
        {
            char c = static_cast<char>(packet_start[pos + i]);
            // Convert to lowercase for case-insensitive matching
            if (c >= 'A' && c <= 'Z')
                c = c - 'A' + 'a';
            name_out[name_pos++] = c;
        }

        pos += len;
    }

    return 0; // Malformed: reached end of packet without null terminator
}

// Extract DNS query domain name from UDP DNS packet (port 53)
// Returns true if a query was found, false otherwise
inline bool extractDnsQuery(
    const uint8_t *data, size_t len, char *query_out, size_t query_max_len)
{
    if (len < sizeof(DnsHeader))
        return false;

    const DnsHeader *header = reinterpret_cast<const DnsHeader *>(data);

    // Convert fields from network byte order
    uint16_t questions = ntohs_uint16(reinterpret_cast<const uint8_t *>(&header->questions));
    uint16_t flags = ntohs_uint16(reinterpret_cast<const uint8_t *>(&header->flags));

    // Check if it's a query (QR bit = 0) and has at least one question
    if ((flags & 0x8000) != 0 || questions == 0)
        return false;

    // Skip header (12 bytes) to get to the first question
    size_t offset = sizeof(DnsHeader);

    // Parse the domain name from the question section
    size_t name_len = parseDnsName(data, len, offset, query_out, query_max_len);
    if (name_len == 0)
        return false;

    // Skip the name and the QTYPE/QCLASS fields (4 bytes total after name)
    offset += name_len;
    if (offset + 4 > len)
        return false;

    // Successfully extracted query name
    return true;
}

// DNS query matching with optional subdomain support
// match_subdomain=true: "google.com" matches "www.google.com", "api.google.com", "google.com"
// match_subdomain=false: exact match only
inline bool matchDnsQuery(const char *query, const char *pattern, bool match_subdomain = true)
{
    if (!query || !pattern || query[0] == '\0' || pattern[0] == '\0')
        return false;

    size_t query_len = std::strlen(query);
    size_t pattern_len = std::strlen(pattern);

    if (pattern_len > query_len)
        return false;

    // Check exact match first
    if (std::strcmp(query, pattern) == 0)
        return true;

    if (match_subdomain)
    {
        // For subdomain matching:
        // "google.com" should match "www.google.com" but NOT "notgoogle.com"
        // Check if pattern appears at the end of query preceded by a dot
        // OR if query ends with pattern (for cases where query is already the domain)

        // Pattern must be shorter than query for subdomain check
        if (pattern_len < query_len)
        {
            // Check if query ends with ".pattern" (e.g., "www.google.com" ends with ".google.com")
            const char *suffix_start = query + query_len - pattern_len;
            if (suffix_start > query && *(suffix_start - 1) == '.' && std::strcmp(suffix_start, pattern) == 0)
                return true;
        }
    }

    return false;
}

} // namespace dns_parser
