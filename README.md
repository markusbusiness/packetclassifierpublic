# Packet Classifier

An embeddable C++17 network traffic classification engine designed for integration into carrier-grade DPI pipelines.

## Features

- **L3/L4 classification**: filtering by IP address (with mask/prefix), port and protocol for IPv4 and IPv6
- **TLS SNI**: Server Name Indication extraction from TLS ClientHello
- **HTTP Host**: parsing of the `Host` header from plaintext HTTP/1.x requests
- **DNS**: domain name extraction from DNS queries with subdomain matching
- **UDP DPI**: payload-based detection of STUN, TURN, RTP and DTLS
- **IPv4/IPv6 reassembly**: IP fragment reassembly with support for out-of-order and overlapping fragments
- **TCP reassembly**: stream reconstruction based on sequence numbers, handling out-of-order segments
- **Custom allocator**: integration via the `Allocator` template parameter with `rebind`
- **LRU eviction**: limit on the number of active flows (`setMaxActiveFlows`)
- **Rule priorities**: control over matching order (`RuleOrder::FIRST/LAST/NEXT/PREV` or a numeric priority)

## Project layout

```
packetclassifier/
├── include/              — library headers
│   ├── classifier.h      — Classifier<Allocator> class template, processPackets
│   ├── api_types.h       — public API types (flowDesc, RuleFilter, SslFilter, …)
│   ├── flow_types.h      — FlowKey, FlowKeyHash, RuleData, RuleOrder
│   ├── flow_state.h      — FlowState (flow state, LRU node)
│   ├── network_headers.h — IpHeader, Ipv6Header, TcpHeader, UdpHeader
│   ├── ip_reassembly.h   — IpReassembler (IPv4 + IPv6 fragmentation)
│   ├── tcp_reassembly.h  — TcpReassemblyBuffer, TcpDirectionBuffer
│   ├── ssl_parser.h      — SNI extraction from TLS ClientHello
│   ├── http_parser.h     — HTTP Host parsing
│   ├── dns_parser.h      — DNS query parsing
│   ├── udp_payload_parser.h — STUN/TURN/RTP/DTLS detection
│   └── user_allocator.h  — UserAllocator<T> (malloc/free wrapper)
├── src/
│   ├── example.cpp       — functional tests (18 tests)
│   └── pcap_analyzer.cpp — pcap file analysis tool
├── tools/
│   ├── performance_tracker.py  — performance measurement automation
│   └── performance_viewer.py   — viewer for collected statistics
└── CMakeLists.txt
```

## Building

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Requirements: C++17, CMake ≥ 3.14, libpcap (only for `pcap_analyzer`).

## Quick start

```cpp
#include "classifier.h"

void *myMalloc(size_t n) { return std::malloc(n); }
void  myFree(void *p)    { std::free(p); }

void onFlow(flowDesc const &d) {
    printf("app=%u\n", d.appIdx);
}

int main() {
    auto &c = createInstance<UserAllocator<uint8_t>>(myMalloc, myFree);
    c.init();
    c.setDerivedFilterCallback(onFlow);

    // Rule: TCP/443 with SNI "example.com"
    RuleFilter f; f.ipproto = IPPROTO_TCP; f.dst_port = htons(443);
    SslFilter  s; s.enabled = true; std::strncpy(s.servername, "example.com", 255);
    c.addRule(1, f, s);

    // Process packets
    const pkt *pkts[] = { /* ... */ };
    uint32_t  results[N];
    uint32_t *rp = results;
    c.processPackets(N, pkts, &rp);

    destroyInstance(c, myFree);
}
```

## API

### Adding rules

```cpp
bool addRule(uint32_t appIdx,
             const RuleFilter       &l3l4,
             const SslFilter        &ssl  = {},
             const HttpFilter       &http = {},
             const UdpPayloadFilter &udp  = {},
             const DnsFilter        &dns  = {});

// With an explicit insertion order
bool addRule(uint32_t appIdx, const RuleFilter &f, …, RuleOrder order);

// With an explicit numeric priority (lower = higher priority)
bool addRule(uint32_t appIdx, const RuleFilter &f, …, uint32_t priority);

void removeRule(uint32_t appIdx);
```

### RuleOrder

| Value | Behavior |
|-------|----------|
| `FIRST` | Insert with the highest priority |
| `LAST` | Insert with the lowest priority (default) |
| `NEXT` | Insert after the most recently added rule |
| `PREV` | Insert before the most recently added rule |

### RuleFilter (L3/L4)

| Field | Type | Description |
|-------|------|-------------|
| `ip_version` | `IpVersion` | `IPv4` or `IPv6` |
| `ipproto` | `uint8_t` | `IPPROTO_TCP`, `IPPROTO_UDP` or `0` (any) |
| `src_ip` / `dst_ip` | `ip_addr_t` | IPv4 address (network byte order), `0` = any |
| `src_mask` / `dst_mask` | `ip_addr_t` | IPv4 subnet mask |
| `src_ip6` / `dst_ip6` | `ip_addr6_t` | IPv6 address, `::` = any |
| `src6_prefix` / `dst6_prefix` | `uint8_t` | IPv6 prefix length (0 = any) |
| `src_port` / `dst_port` | `uint16_t` | Port (network byte order), `0` = any |

### Flow management

```cpp
c.setMaxActiveFlows(100000);   // active flow limit (LRU eviction)
c.setCleanupInterval(10000);   // check once every N packets
size_t n = c.getActiveFlowCount();
```

## Functional tests

```bash
./build/example
```

18 tests, 50 checks, all PASS:

| # | Scenario |
|---|----------|
| 01 | IPv4 basic classification (TCP/80, UDP/53, /16 subnet) |
| 02 | Rule removal |
| 03 | DNS: subdomain, exact match, rejection |
| 04 | TCP OOO: SYN→seg1→seg3→seg2, SNI from TLS |
| 05 | TCP OOO: SYN→seg3→seg1→seg2 |
| 06 | IPv4 IP fragmentation (2 fragments) |
| 07 | IPv4 IP fragmentation OOO (3→1→2) |
| 08 | IP fragmentation combined with TCP OOO |
| 09 | Overlapping IPv4 fragments |
| 10 | Overlapping IPv4 fragments OOO |
| 11 | IPv6 basic classification (UDP) |
| 12 | IPv6 prefix matching (/32) |
| 13 | IPv6 TCP + TLS SNI with TCP reassembly |
| 14 | IPv6 fragmentation (Fragment Extension Header) |
| 15 | HTTP Host filter |
| 16 | UDP STUN DPI |
| 17 | Rule priorities (FIRST overrides LAST) |
| 18 | LRU eviction (setMaxActiveFlows) |

## pcap file analysis

```bash
./build/pcap_analyzer traffic.pcap
```

Requires libpcap (`apt install libpcap-dev`).
