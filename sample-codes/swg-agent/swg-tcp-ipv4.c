/*
 * windivert_mitm_redirect.c
 *
 * Simple WinDivert-based TCP redirector that forwards outbound TCP
 * connections to a transparent MITM proxy (29.10.233.12:8080) and
 * rewrites inbound responses back to the original destination.
 *
 * This example is intentionally simple and suitable for testing/proof-of-concept.
 * It is NOT production-ready: it does not handle TCP sequence/ACK adjustments,
 * does not reassemble streams, and uses a naive linear flow table.
 *
 * Build (MSVC):
 *   cl /Ox /MD windivert_mitm_redirect.c WinDivert.lib
 * Build (MinGW):
 *   gcc -O2 -o windivert_mitm_redirect.exe windivert_mitm_redirect.c -lWinDivert
 *
 *
 * Requirements:
 *  - WinDivert SDK (Windivert.h and WinDivert.lib) available during build
 *  - WinDivert driver (WinDivert.dll) installed (comes with the SDK)
 *  - Run the resulting EXE as Administrator
 *
 * Usage:
 *  - Edit PROXY_IP/PROXY_PORT below if needed
 *  - Run the program as Admin. It will open two WinDivert handles:
 *      1) Outbound TCP (except packets already destined to the proxy)
 *      2) Inbound TCP from the proxy IP
 *  - It keeps a mapping from (client_ip,client_port) -> (orig_server_ip,orig_server_port)
 *    and rewrites packets appropriately.
 *
 * WARNING: Intercepting traffic can be illegal/unethical. Use only on systems
 * you own or are authorised to test.
 */


#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCKAPI_ 

#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include "windivert.h"

#define PROXY_IP_STR "1.1.1.1"
#define PROXY_PORT 8080
#define MAX_FLOWS 65536 // max number of connection to track
#define FLOW_TIMEOUT_SECONDS 300 // timeout for a connection 5 mins

// IPv6 blocking: set to 1 to block IPv6 and force IPv4
#define BLOCK_IPV6 1

typedef struct {
    uint32_t client_ip;    // network order
    uint16_t client_port;  // host order
    uint32_t orig_dst_ip;  // network order
    uint16_t orig_dst_port;// host order
    time_t last_seen;
    int used;
} flow_t;

static flow_t flows[MAX_FLOWS];
static SRWLOCK flows_lock; // lightweight lock

// helper: convert dotted string to network-order uint32
static uint32_t parse_ip(const char* s)
{
    unsigned a, b, c, d;
    if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    return htonl((a << 24) | (b << 16) | (c << 8) | d);
}

// Find flow by client (dst of inbound packet)
static int find_flow_by_client(uint32_t client_ip, uint16_t client_port)
{
    int i;
    AcquireSRWLockShared(&flows_lock);
    for (i = 0; i < MAX_FLOWS; ++i) {
        if (flows[i].used && flows[i].client_ip == client_ip && flows[i].client_port == client_port) {
            ReleaseSRWLockShared(&flows_lock);
            return i;
        }
    }
    ReleaseSRWLockShared(&flows_lock);
    return -1;
}

// Add or update mapping for client -> original destination
static int add_or_update_flow(uint32_t client_ip, uint16_t client_port, uint32_t orig_dst_ip, uint16_t orig_dst_port)
{
    int i;
    time_t now = time(NULL);
    AcquireSRWLockExclusive(&flows_lock);
    // try to update existing
    for (i = 0; i < MAX_FLOWS; ++i) {
        if (flows[i].used && flows[i].client_ip == client_ip && flows[i].client_port == client_port) {
            flows[i].orig_dst_ip = orig_dst_ip;
            flows[i].orig_dst_port = orig_dst_port;
            flows[i].last_seen = now;
            ReleaseSRWLockExclusive(&flows_lock);
            return i;
        }
    }
    // insert new
    for (i = 0; i < MAX_FLOWS; ++i) {
        if (!flows[i].used) {
            flows[i].used = 1;
            flows[i].client_ip = client_ip;
            flows[i].client_port = client_port;
            flows[i].orig_dst_ip = orig_dst_ip;
            flows[i].orig_dst_port = orig_dst_port;
            flows[i].last_seen = now;
            ReleaseSRWLockExclusive(&flows_lock);
            return i;
        }
    }
    // no space
    ReleaseSRWLockExclusive(&flows_lock);
    return -1;
}

static void cleanup_expired_flows(void)
{
    int i;
    time_t now = time(NULL);
    AcquireSRWLockExclusive(&flows_lock);
    for (i = 0; i < MAX_FLOWS; ++i) {
        if (flows[i].used && (now - flows[i].last_seen) > FLOW_TIMEOUT_SECONDS) {
            flows[i].used = 0;
        }
    }
    ReleaseSRWLockExclusive(&flows_lock);
}

// Thread: handle outbound traffic -> rewrite dst to proxy
DWORD WINAPI outbound_thread(LPVOID arg)
{

    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;
    PWINDIVERT_IPHDR ip_header;
    PWINDIVERT_TCPHDR tcp_header;

    while (1) {

        /*
        * WinDivertRecv: receive a packet from the kernel and checks if th packet matches the filter
        * if it does, modify the packet
        * if it does not, pass the packet to the kernel as it is.
        */
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            Sleep(1);
            continue;
        }


        // Now parsing matched packets

        PWINDIVERT_IPV6HDR ip6_header;
        UINT8 ip_proto;
        PWINDIVERT_ICMPHDR icmp_header;
        PWINDIVERT_ICMPV6HDR icmp6_header;
        PWINDIVERT_UDPHDR udp_header;
        PVOID payload;
        UINT payload_len;
        PVOID icmp_payload;
        UINT icmp_payload_len;

        /*
        * WinDivertHelperParsePacket: breaks down the packet into its components
        */
        if (!WinDivertHelperParsePacket(
            packet, packet_len,
            &ip_header,                // IPv4 header out
            &ip6_header,               // IPv6 header out (or NULL)
            &ip_proto,                 // protocol (TCP/UDP/ICMP)
            &icmp_header,              // ICMP header (if any)
            &icmp6_header,             // ICMPv6 header (if any)
            &tcp_header,               // TCP header (we want this)
            &udp_header,               // UDP header
            &payload, &payload_len,    // payload pointer/len
            &icmp_payload, &icmp_payload_len // icmp payload pointer/len
        )) {
            // these packets are not IP/TCP packets, just reinject
            // not an IP/TCP packet, just reinject
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

#if BLOCK_IPV6
        // BLOCK IPv6: Drop IPv6 TCP packets to force IPv4 fallback
        // Note: We allow IPv6 DNS queries to work, but block IPv6 TCP connections
        if (ip6_header != NULL) {
            // IPv6 packet detected
            if (ip_proto == IPPROTO_TCP && tcp_header != NULL) {
                // Drop IPv6 TCP packets - this forces applications to fall back to IPv4
                uint16_t src_port = ntohs(tcp_header->SrcPort);
                uint16_t dst_port = ntohs(tcp_header->DstPort);
                printf("[BLOCK-IPv6] Dropping IPv6 TCP packet (src port %u -> dst port %u) - forcing IPv4 fallback\n",
                    (unsigned)src_port, (unsigned)dst_port);
                // Drop packet - don't reinject
                continue;
            }
            // Allow IPv6 DNS (UDP port 53) to pass through - DNS needs to work
            // But if it's not DNS, drop other IPv6 UDP packets too
            else if (ip_proto == IPPROTO_UDP && udp_header != NULL) {
                uint16_t dst_port = ntohs(udp_header->DstPort);
                if (dst_port != 53) {
                    // Drop non-DNS IPv6 UDP packets
                    printf("[BLOCK-IPv6] Dropping IPv6 UDP packet (dst port %u)\n", (unsigned)dst_port);
                    continue;
                }
                // Allow DNS through
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }
            // Drop other IPv6 packets
            continue;
        }
#endif

        // Only process IPv4 packets from here
        if (ip_header == NULL) {
            // Not IPv4 and not IPv6 (shouldn't happen, but be safe)
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        // save original dest
        uint32_t orig_dst = ip_header->DstAddr; // network order
        uint16_t orig_dst_port = ntohs(tcp_header->DstPort);
        uint32_t client_ip = ip_header->SrcAddr; // network order
        uint16_t client_port = ntohs(tcp_header->SrcPort);

        // store mapping keyed by client_ip/client_port
        add_or_update_flow(client_ip, client_port, orig_dst, orig_dst_port);

        // rewrite destination to proxy
        ip_header->DstAddr = parse_ip(PROXY_IP_STR);
        tcp_header->DstPort = htons((uint16_t)PROXY_PORT);

        //ip_header->SrcAddr = htonl(INADDR_LOOPBACK);
        // recompute checksums
        WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);
        uint32_t client_ip_host = ntohl(client_ip);

        uint32_t orig_dst_host = ntohl(orig_dst); // now host order, easy to split
        printf("[OUT] : %u.%u.%u.%u:%u -> %s:%u [SRC]:%u.%u.%u.%u:%u \n",
            (unsigned)((orig_dst_host >> 24) & 0xFF),
            (unsigned)((orig_dst_host >> 16) & 0xFF),
            (unsigned)((orig_dst_host >> 8) & 0xFF),
            (unsigned)(orig_dst_host & 0xFF),
            (unsigned)orig_dst_port,
            PROXY_IP_STR,
            (unsigned)PROXY_PORT,
            (unsigned)((client_ip_host >> 24) & 0xFF),
            (unsigned)((client_ip_host >> 16) & 0xFF),
            (unsigned)((client_ip_host >> 8) & 0xFF),
            (unsigned)(client_ip_host & 0xFF),
            (unsigned)client_port);

        // send (injected packet will go to kernel and onto proxy)
        if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
            // send failed; drop
        }
    }
    return 0;
}




// Thread: handle inbound traffic from proxy -> rewrite src back to original server
DWORD WINAPI inbound_thread(LPVOID arg)
{
    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;
    PWINDIVERT_IPHDR ip_header;
    PWINDIVERT_TCPHDR tcp_header;

    while (1) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            Sleep(1);
            continue;
        }

        PWINDIVERT_IPV6HDR ip6_header;
        UINT8 ip_proto;
        PWINDIVERT_ICMPHDR icmp_header;
        PWINDIVERT_ICMPV6HDR icmp6_header;
        PWINDIVERT_UDPHDR udp_header;
        PVOID payload;
        UINT payload_len;
        PVOID icmp_payload;
        UINT icmp_payload_len;

        if (!WinDivertHelperParsePacket(packet, packet_len, &ip_header, &ip6_header, &ip_proto, &icmp_header, &icmp6_header, &tcp_header, &udp_header, &payload, &payload_len, &icmp_payload, &icmp_payload_len)) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

#if BLOCK_IPV6
        // BLOCK IPv6: Drop IPv6 inbound packets (shouldn't happen if IPv6 is blocked, but be safe)
        if (ip6_header != NULL) {
            // Drop IPv6 inbound packets
            continue;
        }
#endif

        // Only process IPv4 packets from here
        if (ip_header == NULL || tcp_header == NULL) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        // Packet is from proxy -> client
        uint32_t dst_client_ip = ip_header->DstAddr; // network order
        uint16_t dst_client_port = ntohs(tcp_header->DstPort);

        int idx = find_flow_by_client(dst_client_ip, dst_client_port);
        if (idx < 0) {
            // no mapping; pass through
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }


        // rewrite source (proxy -> original server)
        ip_header->SrcAddr = flows[idx].orig_dst_ip;
        tcp_header->SrcPort = htons(flows[idx].orig_dst_port);

        flows[idx].last_seen = time(NULL);


        uint32_t client_ip_host = ntohl(dst_client_ip);
        uint32_t orig_server_ip_host = ntohl(flows[idx].orig_dst_ip); // flows[] stores orig_dst_ip in network order
        uint16_t orig_server_port = flows[idx].orig_dst_port; // stored in host order

        // Log: proxy -> client ; rewritten src -> original server
        printf("[IN]  : %s:%u -> %u.%u.%u.%u:%u   (rewriting src -> %u.%u.%u.%u:%u)\n",
            PROXY_IP_STR, (unsigned)PROXY_PORT,
            (unsigned)((client_ip_host >> 24) & 0xFF),
            (unsigned)((client_ip_host >> 16) & 0xFF),
            (unsigned)((client_ip_host >> 8) & 0xFF),
            (unsigned)(client_ip_host & 0xFF),
            (unsigned)dst_client_port,
            (unsigned)((orig_server_ip_host >> 24) & 0xFF),
            (unsigned)((orig_server_ip_host >> 16) & 0xFF),
            (unsigned)((orig_server_ip_host >> 8) & 0xFF),
            (unsigned)(orig_server_ip_host & 0xFF),
            (unsigned)orig_server_port);


        // recompute checksums
        WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);


        if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
            // failed to inject
        }
    }
    return 0;
}




int main(void)
{
    HANDLE hOut = INVALID_HANDLE_VALUE, hIn = INVALID_HANDLE_VALUE, hLocal = INVALID_HANDLE_VALUE;
    char filter_out[256];
    char filter_in[256];
    DWORD tid;
    HANDLE thOut = NULL, thIn = NULL, tLocal = NULL;
    uint32_t proxy_ip = parse_ip(PROXY_IP_STR);

    WINDIVERT_ADDRESS addr;
    WINDIVERT_DATA_SOCKET socket_data;
    UINT packet_len;


    InitializeSRWLock(&flows_lock);

    // Build filters: outbound TCP except packets already to proxy IP, and inbound TCP from proxy IP
    // Also capture IPv6 packets if blocking is enabled
#if BLOCK_IPV6
         // Capture IPv6 TCP and UDP packets to block them (but allow IPv6 DNS to work)
    sprintf(filter_out, "(outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s) or (outbound and ipv6 and (tcp or udp))", PROXY_IP_STR, "127.0.0.1");
#else
    sprintf(filter_out, "outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s", PROXY_IP_STR, "127.0.0.1");
#endif
    sprintf(filter_in, "inbound and ip and tcp and ip.SrcAddr == %s", PROXY_IP_STR);

    printf("Opening WinDivert handles...\n");
    printf("Outbound filter: %s\n", filter_out);
    printf("Inbound filter : %s\n", filter_in);

    hOut = WinDivertOpen(filter_out, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (hOut == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "WinDivertOpen(outbound) failed: %u\n", GetLastError());
        return 1;
    }

    hIn = WinDivertOpen(filter_in, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (hIn == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "WinDivertOpen(inbound) failed: %u\n", GetLastError());
        WinDivertClose(hOut);
        return 1;
    }


    // spawn threads
    thOut = CreateThread(NULL, 0, outbound_thread, hOut, 0, &tid);
    thIn = CreateThread(NULL, 0, inbound_thread, hIn, 0, &tid);


    printf("Redirector running. Press Ctrl-C to exit.\n");

    // main loop: cleanup expired flows periodically
    while (1) {
        Sleep(5000);
        cleanup_expired_flows();
    }

    // never reached in this simple example
    CloseHandle(thOut);
    CloseHandle(thIn);
    //CloseHandle(tLocal);

    WinDivertClose(hOut);
    WinDivertClose(hIn);
    //WinDivertClose(hLocal);


    //WSACleanup();

    return 0;
}
