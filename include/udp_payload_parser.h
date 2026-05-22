#pragma once

#include <cstddef>
#include <cstdint>

// UDP payload protocol detection via Deep Packet Inspection (DPI)

enum class UdpAppProto : uint8_t
{
    UNKNOWN = 0,
    STUN,    // STUN (RFC 5389) — Session Traversal Utilities for NAT
    RTP,     // RTP  (RFC 3550) — Real-time Transport Protocol
    DTLS,    // DTLS (RFC 6347) — Datagram Transport Layer Security
    TURN,    // TURN (RFC 5766) — channel data (non-STUN framing)
};

namespace udp_payload
{

// STUN magic cookie (RFC 5389, section 6)
static constexpr uint32_t STUN_MAGIC_COOKIE = 0x2112A442;

// STUN message: first 2 bits of first byte must be 00,
// and bytes [4..7] must equal the magic cookie.
// Minimum STUN header is 20 bytes.
inline bool isStun(const uint8_t *data, size_t len)
{
    if (len < 20)
        return false;

    // First two bits must be 0b00
    if ((data[0] & 0xC0) != 0x00)
        return false;

    // Magic cookie at offset 4
    return data[4] == 0x21 && data[5] == 0x12 && data[6] == 0xA4 && data[7] == 0x42;
}

// TURN ChannelData: first two bits = 01, length >= 4
// (channel number 0x4000-0x7FFF per RFC 5766 section 11)
// Additional check: bytes [2..3] contain the data length, which must be <= (len - 4)
inline bool isTurnChannelData(const uint8_t *data, size_t len)
{
    if (len < 4)
        return false;

    // First two bits must be 0b01
    if ((data[0] & 0xC0) != 0x40)
        return false;

    // Validate embedded length field (bytes 2-3, big-endian)
    uint16_t data_len = (static_cast<uint16_t>(data[2]) << 8) | data[3];
    if (data_len == 0 || data_len > len - 4)
        return false;

    return true;
}

// DTLS: ContentType 20-25 (change_cipher_spec, alert, handshake, application_data, heartbeat)
// followed by version {0xFE, 0xFF} (DTLS 1.0) or {0xFE, 0xFD} (DTLS 1.2)
// Minimum DTLS record header is 13 bytes.
inline bool isDtls(const uint8_t *data, size_t len)
{
    if (len < 13)
        return false;

    uint8_t content_type = data[0];
    if (content_type < 20 || content_type > 25)
        return false;

    // DTLS version: major = 0xFE, minor = 0xFF (1.0) or 0xFD (1.2)
    if (data[1] != 0xFE)
        return false;
    if (data[2] != 0xFF && data[2] != 0xFD)
        return false;

    return true;
}

// RTP: version = 2 (first 2 bits = 0b10), payload type 0-127 (bit 7 of byte 1 can be marker),
// minimum RTP header is 12 bytes.
// We also check that PT (bits 0-6 of byte 1) is in a reasonable range.
inline bool isRtp(const uint8_t *data, size_t len)
{
    if (len < 12)
        return false;

    // Version must be 2 (first 2 bits = 10)
    if ((data[0] >> 6) != 2)
        return false;

    // Payload type (7 bits, byte 1 bits 0-6)
    uint8_t pt = data[1] & 0x7F;

    // Reject PT values that are clearly invalid/reserved
    // Valid dynamic range: 96-127; static: 0-34 (some gaps)
    // We accept 0-34 and 96-127 as likely RTP
    if (pt <= 34 || (pt >= 96 && pt <= 127))
        return true;

    return false;
}

// STUN over TCP has a 2-byte length prefix before the STUN message (RFC 4571).
// Check if data starts with a 2-byte length followed by a valid STUN message.
inline bool isStunTcpFramed(const uint8_t *data, size_t len)
{
    if (len < 22)  // 2 (length prefix) + 20 (min STUN header)
        return false;

    // Skip 2-byte length prefix and check STUN
    return isStun(data + 2, len - 2);
}

// Detect UDP application protocol from payload
inline UdpAppProto detect(const uint8_t *data, size_t len)
{
    if (!data || len == 0)
        return UdpAppProto::UNKNOWN;

    // Order matters: STUN before RTP because STUN has a stronger signature
    if (isStun(data, len))
        return UdpAppProto::STUN;

    // STUN over TCP with 2-byte length prefix framing
    if (isStunTcpFramed(data, len))
        return UdpAppProto::STUN;

    if (isTurnChannelData(data, len))
        return UdpAppProto::TURN;

    if (isDtls(data, len))
        return UdpAppProto::DTLS;

    if (isRtp(data, len))
        return UdpAppProto::RTP;

    return UdpAppProto::UNKNOWN;
}

} // namespace udp_payload
