#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

// PCAP file format structures
#pragma pack(push, 1)
struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 or 0xd4c3b2a1 (swapped)
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;        // 1 = Ethernet
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;       // captured length
    uint32_t orig_len;       // original length
};

struct EthernetHeader {
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint16_t ethertype;      // 0x0800 = IPv4
};
#pragma pack(pop)

constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
constexpr uint16_t ETHERTYPE_QINQ = 0x88a8;

class PcapReader {
public:
    PcapReader() = default;
    ~PcapReader() { close(); }

    bool open(const char* filename) {
        file_ = fopen(filename, "rb");
        if (!file_) return false;

        PcapGlobalHeader ghdr;
        if (fread(&ghdr, sizeof(ghdr), 1, file_) != 1) {
            close();
            return false;
        }

        // Check magic number
        if (ghdr.magic_number == 0xa1b2c3d4) {
            swapped_ = false;
        } else if (ghdr.magic_number == 0xd4c3b2a1) {
            swapped_ = true;
        } else {
            close();
            return false;
        }

        link_type_ = swapped_ ? swap32(ghdr.network) : ghdr.network;
        return true;
    }

    void close() {
        if (file_) {
            fclose(file_);
            file_ = nullptr;
        }
    }

    // Returns pointer to IP packet data and sets pktLen
    // Returns nullptr when no more packets
    // Caller must copy data before next call to nextPacket
    uint8_t* nextPacket(uint16_t& pktLen) {
        if (!file_) return nullptr;

        PcapPacketHeader phdr;
        if (fread(&phdr, sizeof(phdr), 1, file_) != 1) {
            return nullptr;
        }

        uint32_t caplen = swapped_ ? swap32(phdr.incl_len) : phdr.incl_len;
        
        if (caplen > sizeof(buffer_)) {
            // Skip oversized packet
            fseek(file_, caplen, SEEK_CUR);
            return nextPacket(pktLen);
        }

        if (fread(buffer_, caplen, 1, file_) != 1) {
            return nullptr;
        }

        // Skip Ethernet header (14 bytes) if link type is Ethernet
        size_t offset = 0;
        if (link_type_ == 1) {  // Ethernet
            if (caplen < 14) return nextPacket(pktLen);
            
            EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(buffer_);
            uint16_t ethertype = (buffer_[12] << 8) | buffer_[13];
            
            // Handle VLAN tags
            offset = 14;
            while (ethertype == 0x8100 || ethertype == 0x88a8) {  // VLAN
                if (offset + 4 > caplen) return nextPacket(pktLen);
                offset += 4;
                ethertype = (buffer_[offset - 2] << 8) | buffer_[offset - 1];
            }
            
            if (ethertype != 0x0800) {  // Not IPv4
                return nextPacket(pktLen);
            }
        }

        pktLen = static_cast<uint16_t>(caplen - offset);
        return buffer_ + offset;
    }

    void reset() {
        if (file_) {
            fseek(file_, sizeof(PcapGlobalHeader), SEEK_SET);
        }
    }

private:
    static uint32_t swap32(uint32_t val) {
        return ((val >> 24) & 0xff) | ((val >> 8) & 0xff00) |
               ((val << 8) & 0xff0000) | ((val << 24) & 0xff000000);
    }

    FILE* file_ = nullptr;
    bool swapped_ = false;
    uint32_t link_type_ = 0;
    uint8_t buffer_[65536];
};
