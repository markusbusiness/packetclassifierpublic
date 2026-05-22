#pragma once

#include <cstdint>
#include <cstring>

constexpr size_t MAX_HTTP_URI_LENGTH = 512;

struct HttpInfo
{
    char host[256] = {0};
    char uri[MAX_HTTP_URI_LENGTH] = {0};
    char method[16] = {0};
    bool valid = false;
};

inline bool parseHttpRequest(const uint8_t *data, size_t len, HttpInfo &info)
{
    info.valid = false;
    if (len < 16) return false;

    // Check for HTTP methods
    const char* methods[] = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "};
    int method_idx = -1;
    size_t method_len = 0;
    
    for (int i = 0; i < 8; i++) {
        size_t mlen = std::strlen(methods[i]);
        if (len >= mlen && std::memcmp(data, methods[i], mlen) == 0) {
            method_idx = i;
            method_len = mlen - 1;  // without space
            break;
        }
    }
    
    if (method_idx < 0) return false;
    
    // Copy method
    std::memcpy(info.method, methods[method_idx], method_len);
    info.method[method_len] = '\0';
    
    // Find URI (after method, before HTTP/1.x)
    const uint8_t* uri_start = data + method_len + 1;
    const uint8_t* uri_end = nullptr;
    
    for (size_t i = method_len + 1; i < len - 8; i++) {
        if (std::memcmp(data + i, " HTTP/", 6) == 0) {
            uri_end = data + i;
            break;
        }
    }
    
    if (!uri_end) return false;
    
    size_t uri_len = uri_end - uri_start;
    if (uri_len >= MAX_HTTP_URI_LENGTH) uri_len = MAX_HTTP_URI_LENGTH - 1;
    std::memcpy(info.uri, uri_start, uri_len);
    info.uri[uri_len] = '\0';
    
    // Find Host header
    const char* host_header = "Host: ";
    const char* host_header_lc = "host: ";
    const uint8_t* p = data;
    const uint8_t* end = data + len - 6;
    
    while (p < end) {
        if ((std::memcmp(p, host_header, 6) == 0) || (std::memcmp(p, host_header_lc, 6) == 0)) {
            p += 6;
            const uint8_t* host_start = p;
            
            // Find end of line
            while (p < data + len && *p != '\r' && *p != '\n') {
                p++;
            }
            
            size_t host_len = p - host_start;
            
            // Remove port if present
            for (size_t i = 0; i < host_len; i++) {
                if (host_start[i] == ':') {
                    host_len = i;
                    break;
                }
            }
            
            if (host_len >= sizeof(info.host)) host_len = sizeof(info.host) - 1;
            std::memcpy(info.host, host_start, host_len);
            info.host[host_len] = '\0';
            info.valid = true;
            return true;
        }
        p++;
    }
    
    // No Host header found, but it's still valid HTTP
    info.valid = true;
    return true;
}
