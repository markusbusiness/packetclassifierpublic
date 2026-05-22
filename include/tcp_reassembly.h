#pragma once

#include "api_types.h"
#include <algorithm>
#include <cstdint>
#include <cstring>

// TCP reassembly constants

constexpr size_t MAX_TCP_REASSEMBLY_SIZE = 4096; // Max bytes to buffer for SSL parsing
constexpr size_t MAX_OOO_SEGMENTS = 16;          // Max out-of-order segments to buffer
constexpr size_t MAX_OOO_SEGMENT_SIZE = 512;     // Max size per OOO segment

// Out-of-order segment storage

struct OooSegment
{
    uint32_t seq_num = 0;
    uint16_t data_len = 0;
    uint8_t data[MAX_OOO_SEGMENT_SIZE];
};

// Single direction TCP reassembly state

struct TcpDirectionBuffer
{
    uint8_t reassembled_data[MAX_TCP_REASSEMBLY_SIZE];
    size_t reassembled_len = 0;
    uint32_t expected_seq = 0;
    bool syn_seen = false;  // True after we see SYN for this direction

    // Out-of-order segments (segments with seq > expected)
    OooSegment ooo_segments[MAX_OOO_SEGMENTS];
    size_t ooo_count = 0;

    // Initialize with SYN (seq number from SYN packet)
    void initWithSyn(uint32_t syn_seq);

    // Add data segment (only works after SYN)
    void addSegment(uint32_t seq, const uint8_t *data, size_t len);
    void tryMergeOooSegments();
};

// Bidirectional TCP reassembly buffer

struct TcpReassemblyBuffer
{
    TcpDirectionBuffer client_to_server;  // Direction 0: initiator -> responder
    TcpDirectionBuffer server_to_client;  // Direction 1: responder -> initiator

    // Track which direction is which based on first SYN
    ip_addr_t client_ip = 0;
    ip_addr6_t client_ip6;
    uint16_t client_port = 0;
    bool direction_established = false;
};

// TCP reassembly implementation

inline void TcpDirectionBuffer::initWithSyn(uint32_t syn_seq)
{
    if (syn_seen)
        return;  // Already initialized

    syn_seen = true;
    // SYN consumes 1 sequence number, so first data byte will be syn_seq + 1
    expected_seq = syn_seq + 1;

    // Process any buffered OOO segments that might now be in order
    tryMergeOooSegments();
}

inline void TcpDirectionBuffer::addSegment(uint32_t seq, const uint8_t *data, size_t len)
{
    if (len == 0 || !data)
        return;

    // If SYN not seen yet, buffer as OOO
    if (!syn_seen)
    {
        if (ooo_count < MAX_OOO_SEGMENTS && len <= MAX_OOO_SEGMENT_SIZE)
        {
            // Check for duplicate
            for (size_t i = 0; i < ooo_count; ++i)
            {
                if (ooo_segments[i].seq_num == seq)
                    return;
            }
            OooSegment &seg = ooo_segments[ooo_count++];
            seg.seq_num = seq;
            seg.data_len = static_cast<uint16_t>(len);
            std::memcpy(seg.data, data, len);
        }
        return;
    }

    // Calculate relative position
    int32_t offset = static_cast<int32_t>(seq - expected_seq);

    if (offset == 0)
    {
        // In-order segment - append directly
        size_t copy_len = std::min(len, MAX_TCP_REASSEMBLY_SIZE - reassembled_len);
        if (copy_len > 0)
        {
            std::memcpy(reassembled_data + reassembled_len, data, copy_len);
            reassembled_len += copy_len;
            expected_seq += static_cast<uint32_t>(len);
        }
        // Try to merge any OOO segments that are now in order
        tryMergeOooSegments();
    }
    else if (offset > 0)
    {
        // Out-of-order segment (future) - buffer it
        if (ooo_count < MAX_OOO_SEGMENTS && len <= MAX_OOO_SEGMENT_SIZE)
        {
            // Check if we already have this segment
            for (size_t i = 0; i < ooo_count; ++i)
            {
                if (ooo_segments[i].seq_num == seq)
                    return;  // Duplicate
            }

            OooSegment &seg = ooo_segments[ooo_count++];
            seg.seq_num = seq;
            seg.data_len = static_cast<uint16_t>(len);
            std::memcpy(seg.data, data, len);
        }
    }
    // else: offset < 0 means retransmission, ignore
}

inline void TcpDirectionBuffer::tryMergeOooSegments()
{
    bool merged;
    do
    {
        merged = false;
        for (size_t i = 0; i < ooo_count; ++i)
        {
            OooSegment &seg = ooo_segments[i];
            int32_t offset = static_cast<int32_t>(seg.seq_num - expected_seq);

            if (offset <= 0)
            {
                // This segment is now in-order or overlapping
                size_t skip = (offset < 0) ? static_cast<size_t>(-offset) : 0;
                if (skip < seg.data_len)
                {
                    size_t copy_len = std::min(static_cast<size_t>(seg.data_len - skip),
                        MAX_TCP_REASSEMBLY_SIZE - reassembled_len);
                    if (copy_len > 0)
                    {
                        std::memcpy(reassembled_data + reassembled_len, seg.data + skip, copy_len);
                        reassembled_len += copy_len;
                        expected_seq += static_cast<uint32_t>(seg.data_len - skip);
                    }
                }

                // Remove this segment by swapping with last
                if (i < ooo_count - 1)
                {
                    ooo_segments[i] = ooo_segments[ooo_count - 1];
                }
                --ooo_count;
                merged = true;
                break; 
            }
        }
    } while (merged && ooo_count > 0);
}
