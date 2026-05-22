#pragma once

#include "api_types.h"
#include "network_headers.h"
#include <cstring>
#include <map>
#include <unordered_map>
#include <vector>

// IPv4 reassembly key
struct IpReassemblyKey
{
    ip_addr_t src;
    ip_addr_t dst;
    uint16_t id;
    uint8_t proto;

    bool operator==(const IpReassemblyKey &o) const
    {
        return src == o.src && dst == o.dst && id == o.id && proto == o.proto;
    }
};

struct IpReassemblyHash
{
    size_t operator()(const IpReassemblyKey &k) const
    {
        return std::hash<uint32_t>{}(k.src) ^ (std::hash<uint32_t>{}(k.dst) << 1)
               ^ (std::hash<uint16_t>{}(k.id) << 2) ^ (std::hash<uint8_t>{}(k.proto) << 3);
    }
};

// IPv6 reassembly key (uses 32-bit fragment ID + src/dst addresses)
struct Ip6ReassemblyKey
{
    ip_addr6_t src;
    ip_addr6_t dst;
    uint32_t id;    // fragment identification from IPv6 Fragment Header
    uint8_t proto;  // next header after fragment extension

    bool operator==(const Ip6ReassemblyKey &o) const
    {
        return src == o.src && dst == o.dst && id == o.id && proto == o.proto;
    }
};

struct Ip6ReassemblyHash
{
    size_t operator()(const Ip6ReassemblyKey &k) const
    {
        size_t h = std::hash<uint32_t>{}(k.id) ^ (std::hash<uint8_t>{}(k.proto) << 3);
        const uint32_t *s = reinterpret_cast<const uint32_t *>(k.src.addr);
        const uint32_t *d = reinterpret_cast<const uint32_t *>(k.dst.addr);
        for (int i = 0; i < 4; ++i)
        {
            h ^= std::hash<uint32_t>{}(s[i]) * 2654435761u;
            h ^= std::hash<uint32_t>{}(d[i]) * 2246822519u;
        }
        return h;
    }
};

// Fragment buffer template (shared between IPv4 and IPv6 reassemblers)
template<typename Allocator, typename KeyType>
struct IpPacketBufferBase
{
    using ByteAlloc = typename Allocator::template rebind<uint8_t>::other;
    using PayloadVec = std::vector<uint8_t, ByteAlloc>;
    using MapAlloc = typename Allocator::template rebind<std::pair<const uint16_t, PayloadVec>>::other;

    std::map<uint16_t, PayloadVec, std::less<uint16_t>, MapAlloc> fragments;

    size_t total_payload_len = 0;
    bool last_frag_received = false;
    uint8_t ip_header[60];  // stores the first-fragment header (IPv4 up to 60B, IPv6 fixed 40B)
    uint8_t ip_header_len = 0;
    uint64_t last_seen = 0;

    KeyType self_key;
    IpPacketBufferBase *lru_prev = nullptr;
    IpPacketBufferBase *lru_next = nullptr;

    explicit IpPacketBufferBase(const Allocator &alloc) : fragments(alloc) {}
};

template<typename Allocator>
using IpPacketBuffer = IpPacketBufferBase<Allocator, IpReassemblyKey>;

template<typename Allocator>
using Ip6PacketBuffer = IpPacketBufferBase<Allocator, Ip6ReassemblyKey>;

// IPv6 Fragment Extension Header (8 bytes)
#pragma pack(push, 1)
struct Ipv6FragmentHeader
{
    uint8_t  next_header;
    uint8_t  reserved;
    uint16_t frag_offset_flags; // bits 15-3: offset/8, bit 2-1: reserved, bit 0: M flag
    uint32_t identification;
};
#pragma pack(pop)

template<typename Allocator> class IpReassembler
{
private:
    using BufferType4 = IpPacketBuffer<Allocator>;
    using BufferType6 = Ip6PacketBuffer<Allocator>;

    using ReassemblyMap4 = std::unordered_map<IpReassemblyKey,
        BufferType4,
        IpReassemblyHash,
        std::equal_to<IpReassemblyKey>,
        typename Allocator::template rebind<std::pair<const IpReassemblyKey, BufferType4>>::other>;

    using ReassemblyMap6 = std::unordered_map<Ip6ReassemblyKey,
        BufferType6,
        Ip6ReassemblyHash,
        std::equal_to<Ip6ReassemblyKey>,
        typename Allocator::template rebind<std::pair<const Ip6ReassemblyKey, BufferType6>>::other>;

    ReassemblyMap4 buffers4_;
    ReassemblyMap6 buffers6_;
    Allocator allocator_;

    // Separate LRU lists for IPv4 and IPv6
    BufferType4 *lru4_head_ = nullptr;
    BufferType4 *lru4_tail_ = nullptr;
    BufferType6 *lru6_head_ = nullptr;
    BufferType6 *lru6_tail_ = nullptr;

    template<typename BufT>
    void lru_remove(BufT *&head, BufT *&tail, BufT *buf)
    {
        if (buf->lru_prev) buf->lru_prev->lru_next = buf->lru_next;
        else head = buf->lru_next;
        if (buf->lru_next) buf->lru_next->lru_prev = buf->lru_prev;
        else tail = buf->lru_prev;
        buf->lru_prev = buf->lru_next = nullptr;
    }

    template<typename BufT>
    void lru_push_back(BufT *&head, BufT *&tail, BufT *buf)
    {
        buf->lru_prev = tail;
        buf->lru_next = nullptr;
        if (tail) tail->lru_next = buf;
        else head = buf;
        tail = buf;
    }

    // Generic reassembly logic for a fragment buffer
    template<typename BufT>
    bool reassemble(BufT &buffer, uint16_t offset, bool more_fragments,
        const uint8_t *payload, size_t payload_len,
        pkt &reassembled_pkt, bool &is_allocated)
    {
        if (offset == 0)
        {
            buffer.ip_header_len = buffer.ip_header_len; // already set by caller
        }

        auto frag_it = buffer.fragments.find(offset);
        if (frag_it == buffer.fragments.end())
        {
            frag_it = buffer.fragments
                          .emplace(std::piecewise_construct,
                              std::forward_as_tuple(offset),
                              std::forward_as_tuple(allocator_))
                          .first;
        }
        frag_it->second.assign(payload, payload + payload_len);

        if (!more_fragments)
        {
            buffer.last_frag_received = true;
            buffer.total_payload_len = offset + payload_len;
        }

        if (!buffer.last_frag_received)
            return false;

        // Check for gaps
        size_t expected = 0;
        bool gap = buffer.fragments.empty() || buffer.fragments.begin()->first != 0;
        if (!gap)
        {
            for (auto const &[off, data] : buffer.fragments)
            {
                if (off > expected) { gap = true; break; }
                size_t end = off + data.size();
                if (end > expected) expected = end;
            }
        }
        if (gap || expected != buffer.total_payload_len)
            return false;

        size_t full_size = buffer.ip_header_len + buffer.total_payload_len;
        uint8_t *full_data = reinterpret_cast<uint8_t *>(allocator_.allocate(full_size));

        std::memcpy(full_data, buffer.ip_header, buffer.ip_header_len);
        uint8_t *payload_ptr = full_data + buffer.ip_header_len;
        for (auto const &[off, data] : buffer.fragments)
            std::memcpy(payload_ptr + off, data.data(), data.size());

        reassembled_pkt.data = full_data;
        reassembled_pkt.pktLen = (uint16_t)full_size;
        is_allocated = true;
        return true;
    }

    bool processIpv4(const pkt &in_p, pkt &reassembled_pkt, bool &is_allocated, uint64_t pkt_counter)
    {
        IpHeader *ip = reinterpret_cast<IpHeader *>(in_p.data);
        uint16_t frag_off_flags = ntohs(ip->flags_fragment);
        uint16_t offset = (frag_off_flags & 0x1FFF) * 8;
        bool more_fragments = (frag_off_flags & 0x2000) != 0;

        if (offset == 0 && !more_fragments)
        {
            reassembled_pkt = in_p;
            return true;
        }

        IpReassemblyKey key{ip->src_addr, ip->dst_addr, ip->identification, ip->protocol};
        auto it = buffers4_.find(key);
        if (it == buffers4_.end())
            it = buffers4_.emplace(std::piecewise_construct,
                    std::forward_as_tuple(key),
                    std::forward_as_tuple(allocator_)).first;

        BufferType4 &buffer = it->second;
        if (buffer.lru_prev || buffer.lru_next || lru4_head_ == &buffer)
            lru_remove(lru4_head_, lru4_tail_, &buffer);
        buffer.last_seen = pkt_counter;
        buffer.self_key = key;
        lru_push_back(lru4_head_, lru4_tail_, &buffer);

        uint8_t ihl = ip->ihl();
        uint16_t payload_len = in_p.pktLen - ihl;

        if (offset == 0)
        {
            buffer.ip_header_len = ihl;
            std::memcpy(buffer.ip_header, in_p.data, ihl);
        }

        bool done = reassemble(buffer, offset, more_fragments,
            in_p.data + ihl, payload_len, reassembled_pkt, is_allocated);

        if (done)
        {
            // Fix IPv4 header: clear fragment fields, set total length
            IpHeader *new_ip = reinterpret_cast<IpHeader *>(reassembled_pkt.data);
            new_ip->total_length = htons((uint16_t)reassembled_pkt.pktLen);
            new_ip->flags_fragment = 0;
            lru_remove(lru4_head_, lru4_tail_, &buffer);
            buffers4_.erase(key);
        }

        return done;
    }

    bool processIpv6(const pkt &in_p, pkt &reassembled_pkt, bool &is_allocated, uint64_t pkt_counter)
    {
        if (in_p.pktLen < 40)
        {
            reassembled_pkt = in_p;
            return true;
        }

        const Ipv6Header *ip6 = reinterpret_cast<const Ipv6Header *>(in_p.data);

        // Walk extension headers to find Fragment Header (44)
        uint8_t next_hdr = ip6->next_header;
        const uint8_t *pos = in_p.data + 40;
        const uint8_t *end = in_p.data + in_p.pktLen;
        const Ipv6FragmentHeader *frag_hdr = nullptr;

        while (pos < end)
        {
            if (next_hdr == 44) // Fragment
            {
                if (pos + 8 > end) break;
                frag_hdr = reinterpret_cast<const Ipv6FragmentHeader *>(pos);
                break;
            }
            // Extension headers that have a Next Header + Length byte
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60 || next_hdr == 135)
            {
                if (pos + 2 > end) break;
                next_hdr = pos[0];
                uint16_t ext_len = (pos[1] + 1) * 8;
                pos += ext_len;
            }
            else
            {
                break; // not an extension header, stop
            }
        }

        if (!frag_hdr)
        {
            // No fragment header — pass through
            reassembled_pkt = in_p;
            return true;
        }

        uint16_t frag_field = ntohs(frag_hdr->frag_offset_flags);
        uint16_t offset = (frag_field >> 3) * 8;
        bool more_fragments = (frag_field & 0x0001) != 0;
        uint32_t frag_id = ntohl(frag_hdr->identification);
        uint8_t payload_proto = frag_hdr->next_header;

        // Payload starts after fragment header
        const uint8_t *payload_start = reinterpret_cast<const uint8_t *>(frag_hdr) + 8;
        if (payload_start > end) return false;
        size_t payload_len = end - payload_start;

        Ip6ReassemblyKey key{ip6->src_addr, ip6->dst_addr, frag_id, payload_proto};
        auto it = buffers6_.find(key);
        if (it == buffers6_.end())
            it = buffers6_.emplace(std::piecewise_construct,
                    std::forward_as_tuple(key),
                    std::forward_as_tuple(allocator_)).first;

        BufferType6 &buffer = it->second;
        if (buffer.lru_prev || buffer.lru_next || lru6_head_ == &buffer)
            lru_remove(lru6_head_, lru6_tail_, &buffer);
        buffer.last_seen = pkt_counter;
        buffer.self_key = key;
        lru_push_back(lru6_head_, lru6_tail_, &buffer);

        if (offset == 0)
        {
            // Store a synthetic IPv6 header with next_header = payload_proto (no fragment ext)
            uint8_t hdr[40];
            std::memcpy(hdr, in_p.data, 40);
            hdr[6] = payload_proto; // next_header field
            buffer.ip_header_len = 40;
            std::memcpy(buffer.ip_header, hdr, 40);
        }

        bool done = reassemble(buffer, offset, more_fragments,
            payload_start, payload_len, reassembled_pkt, is_allocated);

        if (done)
        {
            // Fix IPv6 payload_len in reassembled header
            Ipv6Header *new_ip6 = reinterpret_cast<Ipv6Header *>(reassembled_pkt.data);
            new_ip6->payload_len = htons((uint16_t)(reassembled_pkt.pktLen - 40));
            lru_remove(lru6_head_, lru6_tail_, &buffer);
            buffers6_.erase(key);
        }

        return done;
    }

public:
    explicit IpReassembler(const Allocator &alloc = Allocator())
        : buffers4_(alloc), buffers6_(alloc), allocator_(alloc)
    {
    }

    uint64_t max_packets = 10000;

    bool processPacket(const pkt &in_p, pkt &reassembled_pkt, bool &is_allocated, uint64_t pkt_counter)
    {
        is_allocated = false;

        if (in_p.pktLen < 1)
        {
            reassembled_pkt = in_p;
            return true;
        }

        uint8_t ip_version = (in_p.data[0] >> 4) & 0x0F;

        if (ip_version == 4)
            return processIpv4(in_p, reassembled_pkt, is_allocated, pkt_counter);
        else if (ip_version == 6)
            return processIpv6(in_p, reassembled_pkt, is_allocated, pkt_counter);

        reassembled_pkt = in_p;
        return true;
    }

    void cleanup(uint64_t packet_counter)
    {
        while (lru4_head_)
        {
            if (packet_counter >= lru4_head_->last_seen
                && (packet_counter - lru4_head_->last_seen) <= max_packets)
                break;
            BufferType4 *to_remove = lru4_head_;
            IpReassemblyKey key = to_remove->self_key;
            lru_remove(lru4_head_, lru4_tail_, to_remove);
            buffers4_.erase(key);
        }

        while (lru6_head_)
        {
            if (packet_counter >= lru6_head_->last_seen
                && (packet_counter - lru6_head_->last_seen) <= max_packets)
                break;
            BufferType6 *to_remove = lru6_head_;
            Ip6ReassemblyKey key = to_remove->self_key;
            lru_remove(lru6_head_, lru6_tail_, to_remove);
            buffers6_.erase(key);
        }
    }
};
