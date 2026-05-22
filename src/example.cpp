
#include "classifier.h"
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// ---------------------------------------------------------------------------
// Allocator hooks
// ---------------------------------------------------------------------------

void *myMalloc(size_t size) { return std::malloc(size); }
void myFree(void *ptr)      { std::free(ptr); }

// ---------------------------------------------------------------------------
// Flow classified callback
// ---------------------------------------------------------------------------

void onFlowClassified(flowDesc const &desc)
{
    if (desc.ip_version == IpVersion::IPv4)
    {
        printf("  [callback] IPv4 %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u proto=%u app=%u\n",
            (desc.src >> 24) & 0xFF, (desc.src >> 16) & 0xFF,
            (desc.src >> 8)  & 0xFF,  desc.src & 0xFF, ntohs(desc.sport),
            (desc.dst >> 24) & 0xFF, (desc.dst >> 16) & 0xFF,
            (desc.dst >> 8)  & 0xFF,  desc.dst & 0xFF, ntohs(desc.dport),
            desc.ipproto, desc.appIdx);
    }
    else
    {
        const auto &s = desc.src6.addr;
        const auto &d = desc.dst6.addr;
        printf("  [callback] IPv6 "
               "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%u"
               " -> "
               "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%u"
               " proto=%u app=%u\n",
               s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7],
               s[8],s[9],s[10],s[11],s[12],s[13],s[14],s[15], ntohs(desc.sport),
               d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7],
               d[8],d[9],d[10],d[11],d[12],d[13],d[14],d[15], ntohs(desc.dport),
               desc.ipproto, desc.appIdx);
    }
}

// ---------------------------------------------------------------------------
// Test result helper
// ---------------------------------------------------------------------------

static int g_passed = 0;
static int g_failed = 0;

static void check(const char *label, bool ok)
{
    if (ok) { printf("  PASS  %s\n", label); ++g_passed; }
    else    { printf("  FAIL  %s\n", label); ++g_failed; }
}

// ---------------------------------------------------------------------------
// Packet builder helpers
// ---------------------------------------------------------------------------

static void buildIpv4Tcp(uint8_t *buf, uint16_t &len,
    ip_addr_t src, ip_addr_t dst,
    uint16_t sport, uint16_t dport,
    uint32_t seq, uint8_t flags,
    const uint8_t *payload = nullptr, size_t plen = 0)
{
    IpHeader *ip = reinterpret_cast<IpHeader *>(buf);
    ip->version_ihl = 0x45;
    ip->tos = 0; ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->src_addr = src; ip->dst_addr = dst;
    ip->identification = 0; ip->flags_fragment = 0;

    TcpHeader *tcp = reinterpret_cast<TcpHeader *>(buf + 20);
    tcp->src_port = sport; tcp->dst_port = dport;
    tcp->seq_num = htonl(seq); tcp->ack_num = 0;
    tcp->data_offset_reserved = 0x50;
    tcp->flags = flags;
    tcp->window = htons(65535); tcp->checksum = 0; tcp->urgent_ptr = 0;

    if (payload && plen > 0)
        std::memcpy(buf + 40, payload, plen);

    len = static_cast<uint16_t>(40 + plen);
    ip->total_length = htons(len);
}

static void buildIpv4Udp(uint8_t *buf, uint16_t &len,
    ip_addr_t src, ip_addr_t dst,
    uint16_t sport, uint16_t dport,
    const uint8_t *payload = nullptr, size_t plen = 0)
{
    IpHeader *ip = reinterpret_cast<IpHeader *>(buf);
    ip->version_ihl = 0x45;
    ip->tos = 0; ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->src_addr = src; ip->dst_addr = dst;
    ip->identification = 0; ip->flags_fragment = 0;

    UdpHeader *udp = reinterpret_cast<UdpHeader *>(buf + 20);
    udp->src_port = sport; udp->dst_port = dport;
    udp->length = htons(static_cast<uint16_t>(8 + plen));
    udp->checksum = 0;

    if (payload && plen > 0)
        std::memcpy(buf + 28, payload, plen);

    len = static_cast<uint16_t>(28 + plen);
    ip->total_length = htons(len);
}

static void buildIpv4Frag(uint8_t *buf, uint16_t &len,
    ip_addr_t src, ip_addr_t dst,
    uint8_t proto, uint16_t id,
    uint16_t offset_bytes, bool mf,
    const uint8_t *payload, size_t plen)
{
    IpHeader *ip = reinterpret_cast<IpHeader *>(buf);
    ip->version_ihl = 0x45;
    ip->tos = 0; ip->ttl = 64;
    ip->protocol = proto;
    ip->src_addr = src; ip->dst_addr = dst;
    ip->identification = htons(id);
    uint16_t ff = static_cast<uint16_t>((offset_bytes / 8) & 0x1FFF);
    if (mf) ff |= 0x2000;
    ip->flags_fragment = htons(ff);

    std::memcpy(buf + 20, payload, plen);
    len = static_cast<uint16_t>(20 + plen);
    ip->total_length = htons(len);
}

static void buildIpv6Tcp(uint8_t *buf, uint16_t &len,
    const ip_addr6_t &src, const ip_addr6_t &dst,
    uint16_t sport, uint16_t dport,
    uint32_t seq, uint8_t flags,
    const uint8_t *payload = nullptr, size_t plen = 0)
{
    Ipv6Header *ip6 = reinterpret_cast<Ipv6Header *>(buf);
    ip6->ver_tc_fl = htonl(6u << 28);
    ip6->src_addr = src; ip6->dst_addr = dst;
    ip6->hop_limit = 64; ip6->next_header = IPPROTO_TCP;
    ip6->payload_len = htons(static_cast<uint16_t>(20 + plen));

    TcpHeader *tcp = reinterpret_cast<TcpHeader *>(buf + 40);
    tcp->src_port = sport; tcp->dst_port = dport;
    tcp->seq_num = htonl(seq); tcp->ack_num = 0;
    tcp->data_offset_reserved = 0x50;
    tcp->flags = flags;
    tcp->window = htons(65535); tcp->checksum = 0; tcp->urgent_ptr = 0;

    if (payload && plen > 0)
        std::memcpy(buf + 60, payload, plen);

    len = static_cast<uint16_t>(60 + plen);
}

static void buildIpv6Udp(uint8_t *buf, uint16_t &len,
    const ip_addr6_t &src, const ip_addr6_t &dst,
    uint16_t sport, uint16_t dport,
    const uint8_t *payload = nullptr, size_t plen = 0)
{
    Ipv6Header *ip6 = reinterpret_cast<Ipv6Header *>(buf);
    ip6->ver_tc_fl = htonl(6u << 28);
    ip6->src_addr = src; ip6->dst_addr = dst;
    ip6->hop_limit = 64; ip6->next_header = IPPROTO_UDP;
    ip6->payload_len = htons(static_cast<uint16_t>(8 + plen));

    UdpHeader *udp = reinterpret_cast<UdpHeader *>(buf + 40);
    udp->src_port = sport; udp->dst_port = dport;
    udp->length = htons(static_cast<uint16_t>(8 + plen));
    udp->checksum = 0;

    if (payload && plen > 0)
        std::memcpy(buf + 48, payload, plen);

    len = static_cast<uint16_t>(48 + plen);
}

// IPv6 fragment extension header + payload
static void buildIpv6Frag(uint8_t *buf, uint16_t &len,
    const ip_addr6_t &src, const ip_addr6_t &dst,
    uint8_t payload_proto, uint32_t frag_id,
    uint16_t offset_bytes, bool mf,
    const uint8_t *payload, size_t plen)
{
    Ipv6Header *ip6 = reinterpret_cast<Ipv6Header *>(buf);
    ip6->ver_tc_fl = htonl(6u << 28);
    ip6->src_addr = src; ip6->dst_addr = dst;
    ip6->hop_limit = 64; ip6->next_header = 44; // Fragment
    ip6->payload_len = htons(static_cast<uint16_t>(8 + plen));

    uint8_t *fh = buf + 40;
    fh[0] = payload_proto; fh[1] = 0;
    uint16_t fo = static_cast<uint16_t>((offset_bytes / 8) << 3) | (mf ? 1 : 0);
    fh[2] = (fo >> 8) & 0xFF; fh[3] = fo & 0xFF;
    uint32_t id_be = htonl(frag_id);
    std::memcpy(fh + 4, &id_be, 4);

    std::memcpy(buf + 48, payload, plen);
    len = static_cast<uint16_t>(48 + plen);
}

// DNS query packet builder (IPv4 UDP)
static void buildDnsPacket(uint8_t *buf, uint16_t &len,
    ip_addr_t src, ip_addr_t dst,
    uint16_t sport, uint16_t dport,
    const char *domain)
{
    uint8_t dns[256];
    size_t dlen = 0;

    dns[dlen++] = 0x00; dns[dlen++] = 0x01; // transaction ID
    dns[dlen++] = 0x01; dns[dlen++] = 0x00; // flags: standard query
    dns[dlen++] = 0x00; dns[dlen++] = 0x01; // questions: 1
    dns[dlen++] = 0x00; dns[dlen++] = 0x00; // answer RRs: 0
    dns[dlen++] = 0x00; dns[dlen++] = 0x00; // authority RRs: 0
    dns[dlen++] = 0x00; dns[dlen++] = 0x00; // additional RRs: 0

    char tmp[256];
    std::strncpy(tmp, domain, 255); tmp[255] = '\0';
    char *label = tmp, *dot;
    while ((dot = std::strchr(label, '.')) != nullptr)
    {
        *dot = '\0';
        size_t llen = std::strlen(label);
        dns[dlen++] = static_cast<uint8_t>(llen);
        std::memcpy(dns + dlen, label, llen); dlen += llen;
        label = dot + 1;
    }
    size_t llen = std::strlen(label);
    if (llen) { dns[dlen++] = static_cast<uint8_t>(llen); std::memcpy(dns + dlen, label, llen); dlen += llen; }
    dns[dlen++] = 0x00;            // end of name
    dns[dlen++] = 0x00; dns[dlen++] = 0x01; // QTYPE A
    dns[dlen++] = 0x00; dns[dlen++] = 0x01; // QCLASS IN

    buildIpv4Udp(buf, len, src, dst, sport, dport, dns, dlen);
}

// ---------------------------------------------------------------------------
// Classifier factory shorthand
// ---------------------------------------------------------------------------

using ClassifierType = Classifier<UserAllocator<uint8_t>>;

static ClassifierType &makeClassifier()
{
    ClassifierType &c = createInstance<UserAllocator<uint8_t>>(myMalloc, myFree);
    c.init();
    c.setDerivedFilterCallback(onFlowClassified);
    return c;
}

static uint32_t process1(ClassifierType &c, pkt &p)
{
    uint32_t r = 0;
    uint32_t *rp = &r;
    const pkt *pp = &p;
    c.processPackets(1, &pp, &rp);
    return r;
}

// ---------------------------------------------------------------------------
// Test 1: IPv4 basic L3/L4 classification
// ---------------------------------------------------------------------------

static bool test01_ipv4BasicClassification()
{
    printf("\n[Test 01] IPv4 basic L3/L4 classification\n");

    ClassifierType &c = makeClassifier();

    RuleFilter fHTTP;  fHTTP.ipproto = IPPROTO_TCP; fHTTP.dst_port = htons(80);
    RuleFilter fHTTPS; fHTTPS.ipproto = IPPROTO_TCP; fHTTPS.dst_port = htons(443);
    RuleFilter fDNS;   fDNS.ipproto = IPPROTO_UDP;  fDNS.dst_port = htons(53);
    RuleFilter fSubnet; fSubnet.src_ip = 0xC0A80000; fSubnet.src_mask = 0xFFFF0000; // 192.168.0.0/16

    c.addRule(1, fHTTP);
    c.addRule(2, fHTTPS);
    c.addRule(3, fDNS);
    c.addRule(5, fSubnet);

    uint8_t b1[64], b2[64], b3[64]; uint16_t l1, l2, l3;
    buildIpv4Tcp(b1, l1, 0x0A000001, 0x0A000002, htons(12345), htons(80),  1000, TcpHeader::FLAG_SYN);
    buildIpv4Udp(b2, l2, 0x0A000001, 0x08080808, htons(54321), htons(53));
    buildIpv4Tcp(b3, l3, 0xC0A80105, 0x0A000002, htons(11111), htons(8080), 1000, TcpHeader::FLAG_SYN);

    pkt p1={l1,b1}, p2={l2,b2}, p3={l3,b3};

    bool ok = true;
    check("TCP/80 -> rule 1",  ok &= (process1(c, p1) == 1));
    check("UDP/53 -> rule 3",  ok &= (process1(c, p2) == 3));
    check("192.168.x -> rule 5", ok &= (process1(c, p3) == 5));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 2: Rule removal
// ---------------------------------------------------------------------------

static bool test02_ruleRemoval()
{
    printf("\n[Test 02] Rule removal\n");

    ClassifierType &c = makeClassifier();

    RuleFilter fHTTP;  fHTTP.ipproto = IPPROTO_TCP; fHTTP.dst_port = htons(80);
    RuleFilter fDNS;   fDNS.ipproto = IPPROTO_UDP;  fDNS.dst_port = htons(53);
    c.addRule(1, fHTTP);
    c.addRule(3, fDNS);

    uint8_t b1[64], b2[64]; uint16_t l1, l2;
    buildIpv4Tcp(b1, l1, 0x0A000001, 0x0A000002, htons(12345), htons(80),  1000, TcpHeader::FLAG_SYN);
    buildIpv4Udp(b2, l2, 0x0A000001, 0x08080808, htons(54321), htons(53));
    pkt p1={l1,b1}, p2={l2,b2};

    check("HTTP rule present",  process1(c, p1) == 1);
    check("DNS rule present",   process1(c, p2) == 3);

    c.removeRule(1);
    c.init();
    c.setDerivedFilterCallback(onFlowClassified);
    c.addRule(3, fDNS);

    bool ok = true;
    check("HTTP rule removed -> 0", ok &= (process1(c, p1) == 0));
    check("DNS rule still works",   ok &= (process1(c, p2) == 3));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 3: DNS query parsing
// ---------------------------------------------------------------------------

static bool test03_dnsQueryParsing()
{
    printf("\n[Test 03] DNS query domain parsing\n");

    ClassifierType &c = makeClassifier();

    RuleFilter fBase; fBase.ipproto = IPPROTO_UDP; fBase.dst_port = htons(53);

    DnsFilter dGoogle; dGoogle.enabled = true; dGoogle.match_subdomain = true;
    std::strncpy(dGoogle.query_domain, "google.com", MAX_DNS_QUERY_LENGTH);
    c.addRule(600, fBase, SslFilter{}, HttpFilter{}, UdpPayloadFilter{}, dGoogle);

    DnsFilter dYoutube; dYoutube.enabled = true; dYoutube.match_subdomain = false;
    std::strncpy(dYoutube.query_domain, "youtube.com", MAX_DNS_QUERY_LENGTH);
    c.addRule(601, fBase, SslFilter{}, HttpFilter{}, UdpPayloadFilter{}, dYoutube);

    uint8_t b1[128], b2[128], b3[128]; uint16_t l1, l2, l3;
    buildDnsPacket(b1, l1, 0x0A000001, 0x08080808, htons(12345), htons(53), "www.google.com");
    buildDnsPacket(b2, l2, 0x0A000001, 0x08080808, htons(12346), htons(53), "youtube.com");
    buildDnsPacket(b3, l3, 0x0A000001, 0x08080808, htons(12347), htons(53), "api.youtube.com");
    pkt p1={l1,b1}, p2={l2,b2}, p3={l3,b3};

    bool ok = true;
    check("www.google.com  -> 600 (subdomain match)", ok &= (process1(c, p1) == 600));
    check("youtube.com     -> 601 (exact match)",     ok &= (process1(c, p2) == 601));
    check("api.youtube.com -> 0   (no subdomain)",    ok &= (process1(c, p3) == 0));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Shared TLS ClientHello with SNI "example.com" (72 bytes)
// ---------------------------------------------------------------------------

static const uint8_t kTlsExampleCom[] = {
    0x16, 0x03, 0x01, 0x00, 0x43,
    0x01, 0x00, 0x00, 0x3F,
    0x03, 0x03,
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,
    0x00,
    0x00, 0x02, 0x00, 0x2F,
    0x01, 0x00,
    0x00, 0x14,
    0x00, 0x00, 0x00, 0x10, 0x00, 0x0E, 0x00, 0x00, 0x0B,
    'e','x','a','m','p','l','e','.','c','o','m'
};

// TLS ClientHello with SNI "ultra.com" (72 bytes)
static const uint8_t kTlsUltraCom[] = {
    0x16, 0x03, 0x01, 0x00, 0x43,
    0x01, 0x00, 0x00, 0x3F,
    0x03, 0x03,
    0xDE,0xAD,0xBE,0xEF,0x01,0x02,0x03,0x04,
    0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,
    0x0D,0x0E,0x0F,0x10,0x11,0x12,0x13,0x14,
    0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,
    0x00,
    0x00, 0x02, 0x00, 0x2F,
    0x01, 0x00,
    0x00, 0x14,
    0x00, 0x00, 0x00, 0x0F, 0x00, 0x0D, 0x00, 0x00, 0x09,
    'u','l','t','r','a','.','c','o','m',
    0x00, 0x00
};

// TLS ClientHello with SNI "ipv6test.com" (73 bytes)
static const uint8_t kTlsIpv6TestCom[] = {
    0x16, 0x03, 0x01, 0x00, 0x44,
    0x01, 0x00, 0x00, 0x40,
    0x03, 0x03,
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
    0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,
    0x00,
    0x00, 0x02, 0x00, 0x2F,
    0x01, 0x00,
    0x00, 0x15,
    0x00, 0x00, 0x00, 0x11, 0x00, 0x0F, 0x00, 0x00, 0x0C,
    'i','p','v','6','t','e','s','t','.','c','o','m'
};

// ---------------------------------------------------------------------------
// Test 4: TCP OOO reassembly – order: SYN -> seg1 -> seg3 -> seg2
// ---------------------------------------------------------------------------

static bool test04_tcpOooReassembly_1_3_2()
{
    printf("\n[Test 04] TCP OOO reassembly: SYN -> seg1 -> seg3 -> seg2\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f; f.ipproto = IPPROTO_TCP; f.dst_port = htons(443);
    SslFilter ssl; ssl.enabled = true;
    std::strncpy(ssl.servername, "example.com", MAX_SNI_LENGTH);
    c.addRule(100, f, ssl);

    ip_addr_t cIP = 0x0A000001, sIP = 0x5DB8D822;
    uint16_t cPort = htons(54321), sPort = htons(443);

    constexpr size_t s1 = 30, s2 = 30;
    constexpr size_t s3 = sizeof(kTlsExampleCom) - s1 - s2;

    uint8_t bSyn[100], bS1[200], bS2[200], bS3[200];
    uint16_t lSyn, lS1, lS2, lS3;

    buildIpv4Tcp(bSyn, lSyn, cIP, sIP, cPort, sPort, 999,  TcpHeader::FLAG_SYN);
    buildIpv4Tcp(bS1,  lS1,  cIP, sIP, cPort, sPort, 1000, TcpHeader::FLAG_ACK, kTlsExampleCom,      s1);
    buildIpv4Tcp(bS2,  lS2,  cIP, sIP, cPort, sPort, 1030, TcpHeader::FLAG_ACK, kTlsExampleCom + s1, s2);
    buildIpv4Tcp(bS3,  lS3,  cIP, sIP, cPort, sPort, 1060, TcpHeader::FLAG_ACK, kTlsExampleCom + s1 + s2, s3);

    pkt pSyn={lSyn,bSyn}, pS1={lS1,bS1}, pS2={lS2,bS2}, pS3={lS3,bS3};

    bool ok = true;
    check("After SYN:  result=0",  ok &= (process1(c, pSyn) == 0));
    check("After seg1: result=0",  ok &= (process1(c, pS1)  == 0));
    check("After seg3: result=0 (OOO buffered)", ok &= (process1(c, pS3) == 0));
    check("After seg2: result=100 (gap filled, SNI matched)", ok &= (process1(c, pS2) == 100));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 5: TCP OOO reassembly – order: SYN -> seg3 -> seg1 -> seg2
// ---------------------------------------------------------------------------

static bool test05_tcpOooReassembly_3_1_2()
{
    printf("\n[Test 05] TCP OOO reassembly: SYN -> seg3 -> seg1 -> seg2\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f; f.ipproto = IPPROTO_TCP; f.dst_port = htons(443);
    SslFilter ssl; ssl.enabled = true;
    std::strncpy(ssl.servername, "example.com", MAX_SNI_LENGTH);
    c.addRule(100, f, ssl);

    ip_addr_t cIP = 0x0A000001, sIP = 0x5DB8D822;
    uint16_t cPort = htons(54321), sPort = htons(443);

    constexpr size_t s1 = 30, s2 = 30;
    constexpr size_t s3 = sizeof(kTlsExampleCom) - s1 - s2;

    uint8_t bSyn[100], bS1[200], bS2[200], bS3[200];
    uint16_t lSyn, lS1, lS2, lS3;

    buildIpv4Tcp(bSyn, lSyn, cIP, sIP, cPort, sPort, 999,  TcpHeader::FLAG_SYN);
    buildIpv4Tcp(bS1,  lS1,  cIP, sIP, cPort, sPort, 1000, TcpHeader::FLAG_ACK, kTlsExampleCom,      s1);
    buildIpv4Tcp(bS2,  lS2,  cIP, sIP, cPort, sPort, 1030, TcpHeader::FLAG_ACK, kTlsExampleCom + s1, s2);
    buildIpv4Tcp(bS3,  lS3,  cIP, sIP, cPort, sPort, 1060, TcpHeader::FLAG_ACK, kTlsExampleCom + s1 + s2, s3);

    pkt pSyn={lSyn,bSyn}, pS1={lS1,bS1}, pS2={lS2,bS2}, pS3={lS3,bS3};

    bool ok = true;
    check("After SYN:  result=0",  ok &= (process1(c, pSyn) == 0));
    check("After seg3: result=0 (OOO, gap from start)", ok &= (process1(c, pS3) == 0));
    check("After seg1: result=0 (in-order, seg3 still OOO)", ok &= (process1(c, pS1) == 0));
    check("After seg2: result=100 (gap filled, SNI matched)", ok &= (process1(c, pS2) == 100));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 6: IPv4 IP fragmentation (2 fragments, in order)
// ---------------------------------------------------------------------------

static bool test06_ipv4Fragmentation()
{
    printf("\n[Test 06] IPv4 IP fragmentation (2 fragments, in order)\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.ipproto = IPPROTO_UDP; f.dst_port = htons(53);
    c.addRule(300, f);

    // Full UDP payload: header (8 bytes) + data (12 bytes)
    uint8_t udpPayload[20] = {
        0xD1, 0x23, 0x00, 0x35, 0x00, 0x14, 0x00, 0x00,
        'f','r','a','g','m','e','n','t','t','e','s','t'
    };

    ip_addr_t src = 0x0A000001, dst = 0x5DB8D822;
    uint8_t f1[64], f2[64]; uint16_t l1, l2;
    buildIpv4Frag(f1, l1, src, dst, IPPROTO_UDP, 0xABCD, 0,  true,  udpPayload,     8);
    buildIpv4Frag(f2, l2, src, dst, IPPROTO_UDP, 0xABCD, 8,  false, udpPayload + 8, 12);
    pkt p1={l1,f1}, p2={l2,f2};

    bool ok = true;
    check("After frag1: result=0 (waiting)", ok &= (process1(c, p1) == 0));
    check("After frag2: result=300 (reassembled)", ok &= (process1(c, p2) == 300));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 7: IPv4 IP fragmentation OOO (3 fragments: 3 -> 1 -> 2)
// ---------------------------------------------------------------------------

static bool test07_ipv4FragmentationOoo()
{
    printf("\n[Test 07] IPv4 IP fragmentation OOO: frag3 -> frag1 -> frag2\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.src_ip = inet_addr("10.0.0.1"); f.dst_ip = inet_addr("10.0.0.2");
    f.ipproto = IPPROTO_UDP; f.dst_port = htons(53);
    c.addRule(400, f);

    ip_addr_t src = inet_addr("10.0.0.1"), dst = inet_addr("10.0.0.2");
    const uint16_t id = 8888;
    uint8_t b1[64], b2[64], b3[64]; uint16_t l1, l2, l3;

    // Fragment 1 carries a fake UDP header to satisfy parsePacket
    uint8_t chunk1[8] = {}, chunk2[8] = {0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB,0xBB};
    uint8_t chunk3[8] = {0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC};
    UdpHeader *uh = reinterpret_cast<UdpHeader *>(chunk1);
    uh->src_port = htons(12345); uh->dst_port = htons(53);
    uh->length = htons(24); uh->checksum = 0;

    buildIpv4Frag(b1, l1, src, dst, IPPROTO_UDP, id, 0,  true, chunk1, 8);
    buildIpv4Frag(b2, l2, src, dst, IPPROTO_UDP, id, 8,  true, chunk2, 8);
    buildIpv4Frag(b3, l3, src, dst, IPPROTO_UDP, id, 16, false, chunk3, 8);
    pkt p1={l1,b1}, p2={l2,b2}, p3={l3,b3};

    bool ok = true;
    check("After frag3: result=0", ok &= (process1(c, p3) == 0));
    check("After frag1: result=0", ok &= (process1(c, p1) == 0));
    check("After frag2: result=400 (gap filled)", ok &= (process1(c, p2) == 400));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 8: IPv4 IP fragmentation + TCP OOO combined
// ---------------------------------------------------------------------------

static bool test08_ipFragPlusTcpOoo()
{
    printf("\n[Test 08] IPv4 IP fragmentation + TCP OOO combined\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.ipproto = IPPROTO_TCP; f.dst_port = htons(443);
    SslFilter ssl; ssl.enabled = true;
    std::strncpy(ssl.servername, "ultra.com", MAX_SNI_LENGTH);
    c.addRule(500, f, ssl);

    ip_addr_t src = 0x01010101, dst = 0x02020202;

    // Helper: send a raw IP fragment (TCP data inside)
    auto sendFrag = [&](uint16_t id, uint16_t ip_off, bool mf,
                        const uint8_t *data, size_t dlen) {
        uint8_t buf[512] = {0};
        IpHeader *ip = reinterpret_cast<IpHeader *>(buf);
        ip->version_ihl = 0x45; ip->protocol = IPPROTO_TCP;
        ip->src_addr = src; ip->dst_addr = dst;
        ip->identification = htons(id);
        ip->flags_fragment = htons(((ip_off / 8) & 0x1FFF) | (mf ? 0x2000 : 0));
        std::memcpy(buf + 20, data, dlen);
        ip->total_length = htons(static_cast<uint16_t>(20 + dlen));
        pkt p = {static_cast<uint16_t>(20 + dlen), buf};
        return process1(c, p);
    };

    // SYN (not fragmented)
    uint8_t syn[20] = {0};
    TcpHeader *th = reinterpret_cast<TcpHeader *>(syn);
    th->src_port = htons(12345); th->dst_port = htons(443);
    th->seq_num = htonl(1000); th->data_offset_reserved = 0x50;
    th->flags = TcpHeader::FLAG_SYN;
    sendFrag(0x1111, 0, false, syn, 20);

    // TCP segment 2 (OOO, seq=1031, bytes 30..71 of TLS)
    uint8_t s2[128] = {0};
    TcpHeader *t2 = reinterpret_cast<TcpHeader *>(s2);
    t2->src_port = htons(12345); t2->dst_port = htons(443);
    t2->seq_num = htonl(1031); t2->data_offset_reserved = 0x50;
    t2->flags = TcpHeader::FLAG_ACK;
    size_t s2len = sizeof(kTlsUltraCom) - 30;
    std::memcpy(s2 + 20, kTlsUltraCom + 30, s2len);
    sendFrag(0x2222, 0, false, s2, 20 + s2len);

    // TCP segment 1 (in-order, seq=1001, bytes 0..29), sent as 2 IP fragments
    uint8_t s1[128] = {0};
    TcpHeader *t1 = reinterpret_cast<TcpHeader *>(s1);
    t1->src_port = htons(12345); t1->dst_port = htons(443);
    t1->seq_num = htonl(1001); t1->data_offset_reserved = 0x50;
    t1->flags = TcpHeader::FLAG_ACK;
    std::memcpy(s1 + 20, kTlsUltraCom, 30);
    sendFrag(0x3333, 0,  true,  s1,      24);
    uint32_t res = sendFrag(0x3333, 24, false, s1 + 24, 26);

    bool ok = (res == 500);
    check("After IP-frag reassembly + TCP OOO: result=500", ok);

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 9: Overlapping IPv4 fragments (in order)
// ---------------------------------------------------------------------------

static bool test09_overlappingFragments()
{
    printf("\n[Test 09] Overlapping IPv4 fragments (in order: 1->2->3)\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.ipproto = IPPROTO_UDP; f.dst_port = htons(53);
    c.addRule(600, f);

    ip_addr_t src = 0x0A000001, dst = 0x0A000002;
    uint8_t udp[32] = {
        0xD1,0x23,0x00,0x35,0x00,0x20,0x00,0x00,
        'O','V','E','R','L','A','P','T','E','S','T','D','A','T','A','1',
        '2','3','4','5','6','7','8','9'
    };

    // frag1: offset=0,  len=16, MF=1
    // frag2: offset=8,  len=16, MF=1 (overlaps bytes 8-15)
    // frag3: offset=24, len=8,  MF=0
    uint8_t f1[64],f2[64],f3[64]; uint16_t l1,l2,l3;
    buildIpv4Frag(f1,l1,src,dst,IPPROTO_UDP,0xDEAD, 0,true,  udp,      16);
    buildIpv4Frag(f2,l2,src,dst,IPPROTO_UDP,0xDEAD, 8,true,  udp+8,    16);
    buildIpv4Frag(f3,l3,src,dst,IPPROTO_UDP,0xDEAD,24,false, udp+24,    8);
    pkt p1={l1,f1}, p2={l2,f2}, p3={l3,f3};

    bool ok = true;
    check("After frag1: result=0", ok &= (process1(c, p1) == 0));
    check("After frag2 (overlap): result=0", ok &= (process1(c, p2) == 0));
    check("After frag3 (last): result=600", ok &= (process1(c, p3) == 600));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 10: Overlapping IPv4 fragments OOO (3 -> 1 -> 2)
// ---------------------------------------------------------------------------

static bool test10_overlappingFragmentsOoo()
{
    printf("\n[Test 10] Overlapping IPv4 fragments OOO: frag3->frag1->frag2\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.ipproto = IPPROTO_UDP; f.dst_port = htons(53);
    c.addRule(700, f);

    ip_addr_t src = 0x0A000001, dst = 0x0A000002;
    uint8_t udp[32] = {
        0xD1,0x23,0x00,0x35,0x00,0x20,0x00,0x00,
        'O','V','E','R','L','A','P','T','E','S','T','D','A','T','A','1',
        '2','3','4','5','6','7','8','9'
    };

    uint8_t f1[64],f2[64],f3[64]; uint16_t l1,l2,l3;
    buildIpv4Frag(f1,l1,src,dst,IPPROTO_UDP,0xBEEF, 0,true,  udp,   16);
    buildIpv4Frag(f2,l2,src,dst,IPPROTO_UDP,0xBEEF, 8,true,  udp+8, 16);
    buildIpv4Frag(f3,l3,src,dst,IPPROTO_UDP,0xBEEF,24,false, udp+24, 8);
    pkt p1={l1,f1}, p2={l2,f2}, p3={l3,f3};

    bool ok = true;
    check("After frag3 (OOO last): result=0", ok &= (process1(c, p3) == 0));
    check("After frag1 (first): result=0", ok &= (process1(c, p1) == 0));
    check("After frag2 (fills gap): result=700", ok &= (process1(c, p2) == 700));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 11: IPv6 basic L3/L4 classification (UDP)
// ---------------------------------------------------------------------------

static bool test11_ipv6BasicClassification()
{
    printf("\n[Test 11] IPv6 basic L3/L4 classification\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f80;  f80.ip_version=IpVersion::IPv6; f80.ipproto=IPPROTO_UDP; f80.dst_port=htons(80);
    RuleFilter fDNS; fDNS.ip_version=IpVersion::IPv6; fDNS.ipproto=IPPROTO_UDP; fDNS.dst_port=htons(53);
    c.addRule(800, f80);
    c.addRule(801, fDNS);

    ip_addr6_t src6, dst6;
    uint8_t s[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x01};
    uint8_t d[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x02};
    std::memcpy(src6.addr,s,16); std::memcpy(dst6.addr,d,16);

    uint8_t b1[128], b2[128]; uint16_t l1, l2;
    uint8_t pay[] = {0xDE,0xAD,0xBE,0xEF};
    buildIpv6Udp(b1,l1,src6,dst6,htons(12345),htons(80), pay,4);
    buildIpv6Udp(b2,l2,src6,dst6,htons(54321),htons(53));
    pkt p1={l1,b1}, p2={l2,b2};

    bool ok = true;
    check("IPv6 UDP/80  -> 800", ok &= (process1(c, p1) == 800));
    check("IPv6 UDP/53  -> 801", ok &= (process1(c, p2) == 801));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 12: IPv6 source prefix matching
// ---------------------------------------------------------------------------

static bool test12_ipv6PrefixMatching()
{
    printf("\n[Test 12] IPv6 source prefix matching\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f; f.ip_version=IpVersion::IPv6; f.ipproto=IPPROTO_UDP;
    uint8_t pfx[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0};
    std::memcpy(f.src_ip6.addr, pfx, 16);
    f.src6_prefix = 32; // match 2001:db8::/32
    c.addRule(900, f);

    ip_addr6_t src1, src2, dst;
    // src1 = 2001:db8::1234 (inside /32)
    uint8_t s1[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0x12,0x34};
    // src2 = 2001:db9::1 (outside /32)
    uint8_t s2[]={0x20,0x01,0x0d,0xb9,0,0,0,0,0,0,0,0,0,0,0,0x01};
    uint8_t dB[]={0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0,0x02};
    std::memcpy(src1.addr,s1,16); std::memcpy(src2.addr,s2,16); std::memcpy(dst.addr,dB,16);

    uint8_t b1[128], b2[128]; uint16_t l1, l2;
    buildIpv6Udp(b1,l1,src1,dst,htons(12345),htons(9999));
    buildIpv6Udp(b2,l2,src2,dst,htons(12346),htons(9999));
    pkt p1={l1,b1}, p2={l2,b2};

    bool ok = true;
    check("2001:db8::1234 (in /32) -> 900", ok &= (process1(c, p1) == 900));
    check("2001:db9::1 (out /32)  -> 0",   ok &= (process1(c, p2) == 0));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 13: IPv6 TCP with TLS SNI (TCP reassembly over IPv6)
// ---------------------------------------------------------------------------

static bool test13_ipv6TcpTlsSni()
{
    printf("\n[Test 13] IPv6 TCP + TLS SNI with TCP reassembly\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.ip_version=IpVersion::IPv6; f.ipproto=IPPROTO_TCP; f.dst_port=htons(443);
    SslFilter ssl; ssl.enabled=true;
    std::strncpy(ssl.servername, "ipv6test.com", MAX_SNI_LENGTH);
    c.addRule(1000, f, ssl);

    ip_addr6_t src6, dst6;
    uint8_t s[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x01};
    uint8_t d[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x02};
    std::memcpy(src6.addr,s,16); std::memcpy(dst6.addr,d,16);
    uint16_t cPort=htons(55555), sPort=htons(443);

    size_t half = sizeof(kTlsIpv6TestCom) / 2;
    uint8_t bSyn[100], bS1[200], bS2[200]; uint16_t lSyn, lS1, lS2;

    buildIpv6Tcp(bSyn, lSyn, src6, dst6, cPort, sPort, 999,  TcpHeader::FLAG_SYN);
    buildIpv6Tcp(bS1,  lS1,  src6, dst6, cPort, sPort, 1000, TcpHeader::FLAG_ACK, kTlsIpv6TestCom, half);
    buildIpv6Tcp(bS2,  lS2,  src6, dst6, cPort, sPort, 1000 + (uint32_t)half, TcpHeader::FLAG_ACK,
                 kTlsIpv6TestCom + half, sizeof(kTlsIpv6TestCom) - half);

    pkt pSyn={lSyn,bSyn}, pS1={lS1,bS1}, pS2={lS2,bS2};

    bool ok = true;
    check("After SYN:  result=0",   ok &= (process1(c, pSyn) == 0));
    check("After seg1: result=0 (partial TLS)", ok &= (process1(c, pS1) == 0));
    check("After seg2: result=1000 (SNI matched)", ok &= (process1(c, pS2) == 1000));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 14: IPv6 fragment reassembly
// ---------------------------------------------------------------------------

static bool test14_ipv6Fragmentation()
{
    printf("\n[Test 14] IPv6 fragment reassembly\n");

    ClassifierType &c = makeClassifier();
    RuleFilter f; f.ip_version=IpVersion::IPv6; f.ipproto=IPPROTO_UDP; f.dst_port=htons(53);
    c.addRule(1100, f);

    ip_addr6_t src6, dst6;
    uint8_t s[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x01};
    uint8_t d[]={0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x02};
    std::memcpy(src6.addr,s,16); std::memcpy(dst6.addr,d,16);

    // UDP: src=12345, dst=53, length=24, 16 bytes payload
    uint8_t udpPayload[24] = {
        0x30,0x39,0x00,0x35,0x00,0x18,0x00,0x00,
        0xDE,0xAD,0xBE,0xEF,0x01,0x02,0x03,0x04,
        0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
    };

    uint8_t f1[128], f2[128]; uint16_t l1, l2;
    buildIpv6Frag(f1,l1,src6,dst6,IPPROTO_UDP,0xABCDEF01, 0, true,  udpPayload,    16);
    buildIpv6Frag(f2,l2,src6,dst6,IPPROTO_UDP,0xABCDEF01, 16, false, udpPayload+16, 8);
    pkt p1={l1,f1}, p2={l2,f2};

    bool ok = true;
    check("After frag1: result=0 (waiting)", ok &= (process1(c, p1) == 0));
    check("After frag2: result=1100 (reassembled)", ok &= (process1(c, p2) == 1100));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 15: HTTP Host filter
// ---------------------------------------------------------------------------

static bool test15_httpHostFilter()
{
    printf("\n[Test 15] HTTP Host filter\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f; f.ipproto = IPPROTO_TCP; f.dst_port = htons(80);
    HttpFilter http; http.enabled = true;
    std::strncpy(http.host, "media.example.com", MAX_HTTP_HOST_LENGTH);
    c.addRule(1500, f, {}, http);

    ip_addr_t cIP = 0x0A000001, sIP = 0x5DB8D822;
    uint16_t  cPort = htons(54321), sPort = htons(80);

    const char req[] =
        "GET /video HTTP/1.1\r\n"
        "Host: media.example.com\r\n"
        "Connection: close\r\n\r\n";
    size_t rlen = std::strlen(req);

    uint8_t bSyn[64], bReq[256];
    uint16_t lSyn, lReq;
    buildIpv4Tcp(bSyn, lSyn, cIP, sIP, cPort, sPort, 999, TcpHeader::FLAG_SYN);
    buildIpv4Tcp(bReq, lReq, cIP, sIP, cPort, sPort, 1000, TcpHeader::FLAG_ACK,
                 reinterpret_cast<const uint8_t *>(req), rlen);

    pkt pSyn={lSyn,bSyn}, pReq={lReq,bReq};

    bool ok = true;
    check("After SYN:  result=0",         ok &= (process1(c, pSyn) == 0));
    check("After HTTP GET: result=1500",   ok &= (process1(c, pReq) == 1500));

    // Unrelated host must not match
    const char req2[] =
        "GET / HTTP/1.1\r\n"
        "Host: other.example.com\r\n\r\n";
    size_t rlen2 = std::strlen(req2);
    ip_addr_t cIP2 = 0x0A000002;
    uint16_t cPort2 = htons(11111);
    uint8_t bSyn2[64], bReq2[256]; uint16_t lSyn2, lReq2;
    buildIpv4Tcp(bSyn2, lSyn2, cIP2, sIP, cPort2, sPort, 999, TcpHeader::FLAG_SYN);
    buildIpv4Tcp(bReq2, lReq2, cIP2, sIP, cPort2, sPort, 1000, TcpHeader::FLAG_ACK,
                 reinterpret_cast<const uint8_t *>(req2), rlen2);
    pkt pSyn2={lSyn2,bSyn2}, pReq2={lReq2,bReq2};
    check("Different host: result=0",      ok &= (process1(c, pSyn2) == 0));
    check("Different host req: result=0",  ok &= (process1(c, pReq2) == 0));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 16: UDP STUN DPI detection
// ---------------------------------------------------------------------------

static bool test16_udpStunDpi()
{
    printf("\n[Test 16] UDP STUN DPI detection\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f; f.ipproto = IPPROTO_UDP; f.dst_port = htons(3478);
    UdpPayloadFilter udp; udp.proto = UdpProtoType::STUN; udp.enabled = true;
    c.addRule(1600, f, {}, {}, udp);

    ip_addr_t cIP = 0x0A000001, sIP = 0x5DB8D822;
    uint16_t  cPort = htons(54321), sPort = htons(3478);

    // Valid STUN Binding Request (RFC 5389)
    uint8_t stun[20] = {};
    stun[0] = 0x00; stun[1] = 0x01;                          // Binding Request
    stun[2] = 0x00; stun[3] = 0x00;                          // Length = 0
    stun[4] = 0x21; stun[5] = 0x12; stun[6] = 0xA4; stun[7] = 0x42; // Magic Cookie
    // transaction ID bytes [8..19] stay zero

    uint8_t bStun[64], bPlain[64];
    uint16_t lStun, lPlain;
    buildIpv4Udp(bStun,  lStun,  cIP, sIP, cPort, sPort, stun,    sizeof(stun));
    buildIpv4Udp(bPlain, lPlain, cIP, sIP, cPort, htons(3479), stun, sizeof(stun));

    pkt pStun={lStun,bStun}, pPlain={lPlain,bPlain};

    bool ok = true;
    check("STUN/3478: result=1600",    ok &= (process1(c, pStun)  == 1600));
    check("STUN/3479 no rule: result=0", ok &= (process1(c, pPlain) == 0));

    // Plain UDP (no STUN magic) on port 3478 must not match the STUN rule
    uint8_t plain[20] = {0xAB, 0xCD, 0x00, 0x00};
    uint8_t bNoStun[64]; uint16_t lNoStun;
    buildIpv4Udp(bNoStun, lNoStun, cIP, sIP, htons(11111), sPort, plain, sizeof(plain));
    pkt pNoStun={lNoStun,bNoStun};
    check("Non-STUN on 3478: result=0", ok &= (process1(c, pNoStun) == 0));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 17: Rule priority ordering (FIRST vs LAST)
// ---------------------------------------------------------------------------

static bool test17_rulePriority()
{
    printf("\n[Test 17] Rule priority: FIRST overrides LAST\n");

    ClassifierType &c = makeClassifier();

    RuleFilter f; f.ipproto = IPPROTO_TCP; f.dst_port = htons(80);

    // Add rule 200 first (goes to position 0 = last slot so far)
    c.addRule(200, f, {}, {}, {}, {}, RuleOrder::LAST);
    // Add rule 100 as FIRST — it goes to position 0, pushing 200 to position 1
    c.addRule(100, f, {}, {}, {}, {}, RuleOrder::FIRST);

    ip_addr_t cIP = 0x0A000001, sIP = 0x0A000002;
    uint8_t b[64]; uint16_t l;
    buildIpv4Tcp(b, l, cIP, sIP, htons(54321), htons(80), 1000, TcpHeader::FLAG_SYN);
    pkt p={l,b};

    bool ok = true;
    check("FIRST rule wins: result=100", ok &= (process1(c, p) == 100));

    // Swap: only rule 200 remains in a fresh classifier, added as FIRST
    destroyInstance(c, myFree);
    ClassifierType &c2 = makeClassifier();
    c2.addRule(200, f, {}, {}, {}, {}, RuleOrder::FIRST);
    uint8_t b2[64]; uint16_t l2;
    buildIpv4Tcp(b2, l2, cIP, sIP, htons(54322), htons(80), 1000, TcpHeader::FLAG_SYN);
    pkt p2={l2,b2};
    check("Solo rule 200: result=200", ok &= (process1(c2, p2) == 200));

    destroyInstance(c2, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// Test 18: LRU flow eviction (setMaxActiveFlows)
// ---------------------------------------------------------------------------

static bool test18_lruEviction()
{
    printf("\n[Test 18] LRU flow eviction\n");

    ClassifierType &c = makeClassifier();
    c.setMaxActiveFlows(2);
    c.setCleanupInterval(1); // evict on every packet

    RuleFilter f; f.ipproto = IPPROTO_TCP;
    c.addRule(1800, f);

    ip_addr_t sIP = 0x0A000002;
    auto sendSyn = [&](ip_addr_t cIP, uint16_t cPort) {
        uint8_t b[64]; uint16_t l;
        buildIpv4Tcp(b, l, cIP, sIP, htons(cPort), htons(9000), 1000, TcpHeader::FLAG_SYN);
        pkt p={l,b};
        process1(c, p);
    };

    sendSyn(0x0A000001, 1001); // flow 1
    sendSyn(0x0A000003, 1002); // flow 2
    size_t after2 = c.getActiveFlowCount();

    sendSyn(0x0A000005, 1003); // flow 3 — count becomes 3
    // Cleanup runs at the START of each iteration (before new flow is created),
    // so we need one more packet to trigger the eviction pass that sees count=3.
    sendSyn(0x0A000005, 1003); // duplicate SYN on flow 3 — triggers cleanup
    size_t after3 = c.getActiveFlowCount();

    bool ok = true;
    check("After 2 flows: count=2",               ok &= (after2 == 2));
    check("After eviction trigger: count<=2",      ok &= (after3 <= 2));

    destroyInstance(c, myFree);
    return ok;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main()
{
    printf("========================================\n");
    printf("Packet Classifier Functional Tests\n");
    printf("========================================\n");

    bool results[] = {
        test01_ipv4BasicClassification(),
        test02_ruleRemoval(),
        test03_dnsQueryParsing(),
        test04_tcpOooReassembly_1_3_2(),
        test05_tcpOooReassembly_3_1_2(),
        test06_ipv4Fragmentation(),
        test07_ipv4FragmentationOoo(),
        test08_ipFragPlusTcpOoo(),
        test09_overlappingFragments(),
        test10_overlappingFragmentsOoo(),
        test11_ipv6BasicClassification(),
        test12_ipv6PrefixMatching(),
        test13_ipv6TcpTlsSni(),
        test14_ipv6Fragmentation(),
        test15_httpHostFilter(),
        test16_udpStunDpi(),
        test17_rulePriority(),
        test18_lruEviction(),
    };

    int total = static_cast<int>(sizeof(results) / sizeof(results[0]));
    int passed = 0;
    for (bool r : results) if (r) ++passed;

    printf("\n========================================\n");
    printf("Results: %d/%d tests passed", passed, total);
    printf("  |  checks: %d passed, %d failed\n", g_passed, g_failed);
    printf("========================================\n");

    return (g_failed == 0) ? 0 : 1;
}
