#pragma once

#include <cstdint>
#include <cstring>

// SSL/TLS parsing helpers

namespace ssl_parser
{

constexpr uint8_t TLS_CONTENT_TYPE_HANDSHAKE = 22;
constexpr uint8_t TLS_HANDSHAKE_CLIENT_HELLO = 1;
constexpr uint16_t TLS_EXT_SERVER_NAME = 0;
constexpr uint8_t SNI_TYPE_HOSTNAME = 0;

// Extract SNI from TLS ClientHello
// Returns true if SNI was found, false otherwise
inline bool extractSni(const uint8_t *data, size_t len, char *sni_out, size_t sni_max_len)
{
    if (len < 5)
        return false;

    // TLS record header
    uint8_t content_type = data[0];
    if (content_type != TLS_CONTENT_TYPE_HANDSHAKE)
        return false;

    // TLS version (data[1], data[2])
    uint16_t record_len = (static_cast<uint16_t>(data[3]) << 8) | data[4];
    if (len < 5u + record_len)
        return false;

    const uint8_t *handshake = data + 5;
    size_t handshake_len = record_len;

    if (handshake_len < 4)
        return false;

    uint8_t handshake_type = handshake[0];
    if (handshake_type != TLS_HANDSHAKE_CLIENT_HELLO)
        return false;

    // Handshake length (3 bytes)
    uint32_t hs_len =
        (static_cast<uint32_t>(handshake[1]) << 16) | (static_cast<uint32_t>(handshake[2]) << 8) | handshake[3];
    if (handshake_len < 4 + hs_len)
        return false;

    const uint8_t *client_hello = handshake + 4;
    size_t ch_len = hs_len;

    // ClientHello structure:
    // - 2 bytes: client version
    // - 32 bytes: random
    // - 1 byte: session_id length + session_id
    // - 2 bytes: cipher_suites length + cipher_suites
    // - 1 byte: compression_methods length + compression_methods
    // - 2 bytes: extensions length + extensions

    if (ch_len < 2 + 32 + 1)
        return false;

    size_t pos = 2 + 32;  // Skip version and random

    // Session ID
    uint8_t session_id_len = client_hello[pos];
    pos += 1 + session_id_len;
    if (pos + 2 > ch_len)
        return false;

    // Cipher suites
    uint16_t cipher_suites_len = (static_cast<uint16_t>(client_hello[pos]) << 8) | client_hello[pos + 1];
    pos += 2 + cipher_suites_len;
    if (pos + 1 > ch_len)
        return false;

    // Compression methods
    uint8_t compression_len = client_hello[pos];
    pos += 1 + compression_len;
    if (pos + 2 > ch_len)
        return false;

    // Extensions
    uint16_t extensions_len = (static_cast<uint16_t>(client_hello[pos]) << 8) | client_hello[pos + 1];
    pos += 2;
    if (pos + extensions_len > ch_len)
        return false;

    const uint8_t *extensions = client_hello + pos;
    size_t ext_pos = 0;

    while (ext_pos + 4 <= extensions_len)
    {
        uint16_t ext_type = (static_cast<uint16_t>(extensions[ext_pos]) << 8) | extensions[ext_pos + 1];
        uint16_t ext_len = (static_cast<uint16_t>(extensions[ext_pos + 2]) << 8) | extensions[ext_pos + 3];
        ext_pos += 4;

        if (ext_pos + ext_len > extensions_len)
            break;

        if (ext_type == TLS_EXT_SERVER_NAME && ext_len >= 5)
        {
            // SNI extension structure:
            // - 2 bytes: server_name_list length
            // - 1 byte: name_type (0 = hostname)
            // - 2 bytes: name length
            // - name bytes
            const uint8_t *sni_ext = extensions + ext_pos;
            // uint16_t sni_list_len = (static_cast<uint16_t>(sni_ext[0]) << 8) | sni_ext[1];
            uint8_t name_type = sni_ext[2];
            uint16_t name_len = (static_cast<uint16_t>(sni_ext[3]) << 8) | sni_ext[4];

            if (name_type == SNI_TYPE_HOSTNAME && name_len > 0 && name_len <= sni_max_len - 1
                && ext_len >= 5u + name_len)
            {
                std::memcpy(sni_out, sni_ext + 5, name_len);
                sni_out[name_len] = '\0';
                return true;
            }
        }

        ext_pos += ext_len;
    }

    return false;
}

}  // namespace ssl_parser
