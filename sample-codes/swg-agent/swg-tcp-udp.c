/*
 * windivert_mitm_redirect_with_udp.c
 *
 * WinDivert-based redirector that forwards outbound TCP and UDP
 * connections to a transparent MITM proxy and rewrites inbound responses
 * back to the original destination.
 *
 * This extends the original example to also handle UDP (e.g. QUIC/HTTP3).
 * NOTE: MITMing QUIC is non-trivial in practice; this example only performs
 * packet-level IP/port rewriting and maintains a simple client->orig mapping.
 * It does NOT perform stream reassembly, NUMERIC sequence adjustments, or
 * QUIC/TLS handling. Use only for testing/learning on systems you own.
 *
 * Build (MSVC):
 *   cl /Ox /MD windivert_mitm_redirect_with_udp.c WinDivert.lib
 * Build (MinGW):
 *   gcc -O2 -o windivert_mitm_redirect_with_udp.exe windivert_mitm_redirect_with_udp.c -lWinDivert -lws2_32
 */

#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCKAPI_

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include "windivert.h"

#define PROXY_IP_STR "1.1.1.1"
#define PROXY_PORT 443
#define MAX_FLOWS 65536 // max number of connections to track (TCP/UDP)
#define FLOW_TIMEOUT_SECONDS 300 // 5 minutes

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

// Find flow by client (dst of inbound packet). client_ip is network order, client_port is host order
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

// Thread: handle outbound traffic -> rewrite dst to proxy (TCP and UDP)
DWORD WINAPI outbound_thread(LPVOID arg)
{
    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;
    PWINDIVERT_IPHDR ip_header;
    PWINDIVERT_TCPHDR tcp_header;
    PWINDIVERT_UDPHDR udp_header;

    while (1) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            Sleep(1);
            continue;
        }

        PWINDIVERT_IPV6HDR ip6_header;
        UINT8 ip_proto;
        PWINDIVERT_ICMPHDR icmp_header;
        PWINDIVERT_ICMPV6HDR icmp6_header;
        PVOID payload;
        UINT payload_len;
        PVOID icmp_payload;
        UINT icmp_payload_len;

        if (!WinDivertHelperParsePacket(
            packet, packet_len,
            &ip_header,
            &ip6_header,
            &ip_proto,
            &icmp_header,
            &icmp6_header,
            &tcp_header,
            &udp_header,
            &payload, &payload_len,
            &icmp_payload, &icmp_payload_len
        )) {
            // not IP/TCP/UDP - reinject
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        if (ip_header == NULL) {
            // IPv6 or non-IPv4 — reinject
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        // Handle TCP
        if (ip_proto == IPPROTO_TCP && tcp_header != NULL) {
            uint32_t orig_dst = ip_header->DstAddr; // network order
            uint16_t orig_dst_port = ntohs(tcp_header->DstPort);
            uint32_t client_ip = ip_header->SrcAddr; // network order
            uint16_t client_port = ntohs(tcp_header->SrcPort); // host order

            add_or_update_flow(client_ip, client_port, orig_dst, orig_dst_port);

            // rewrite destination to proxy
            ip_header->DstAddr = parse_ip(PROXY_IP_STR);
            tcp_header->DstPort = htons((uint16_t)PROXY_PORT);

            WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);

            uint32_t client_ip_host = ntohl(client_ip);
            uint32_t orig_dst_host = ntohl(orig_dst);
            printf("[OUT-TCP] : %u.%u.%u.%u:%u -> %s:%u [SRC]:%u.%u.%u.%u:%u \n",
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

            if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                // failed to inject
            }
            continue;
        }

        // Handle UDP
        if (ip_proto == IPPROTO_UDP && udp_header != NULL) {
            uint32_t orig_dst = ip_header->DstAddr; // network order
            uint16_t orig_dst_port = ntohs(udp_header->DstPort);
            uint32_t client_ip = ip_header->SrcAddr; // network order
            uint16_t client_port = ntohs(udp_header->SrcPort); // host order

            // Map client -> original dst so inbound from proxy can be rewritten
            add_or_update_flow(client_ip, client_port, orig_dst, orig_dst_port);

            // rewrite destination to proxy
            ip_header->DstAddr = parse_ip(PROXY_IP_STR);
            udp_header->DstPort = htons((uint16_t)PROXY_PORT);

            WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);

            uint32_t client_ip_host = ntohl(client_ip);
            uint32_t orig_dst_host = ntohl(orig_dst);
            printf("[OUT-UDP] : %u.%u.%u.%u:%u -> %s:%u [SRC]:%u.%u.%u.%u:%u \n",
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

            if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                // failed to inject
            }
            continue;
        }

        // Anything else - reinject
        WinDivertSend(handle, packet, packet_len, NULL, &addr);
    }
    return 0;
}

// Thread: handle inbound traffic from proxy -> rewrite src back to original server (TCP and UDP)
DWORD WINAPI inbound_thread(LPVOID arg)
{
    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;
    PWINDIVERT_IPHDR ip_header;
    PWINDIVERT_TCPHDR tcp_header;
    PWINDIVERT_UDPHDR udp_header;

    while (1) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            Sleep(1);
            continue;
        }

        PWINDIVERT_IPV6HDR ip6_header;
        UINT8 ip_proto;
        PWINDIVERT_ICMPHDR icmp_header;
        PWINDIVERT_ICMPV6HDR icmp6_header;
        PVOID payload;
        UINT payload_len;
        PVOID icmp_payload;
        UINT icmp_payload_len;

        if (!WinDivertHelperParsePacket(packet, packet_len, &ip_header, &ip6_header, &ip_proto, &icmp_header, &icmp6_header, &tcp_header, &udp_header, &payload, &payload_len, &icmp_payload, &icmp_payload_len)) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        if (ip_header == NULL) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        // Inbound from proxy -> client
        uint32_t dst_client_ip = ip_header->DstAddr; // network order
        uint16_t dst_client_port = 0;

        if (ip_proto == IPPROTO_TCP && tcp_header != NULL) {
            dst_client_port = ntohs(tcp_header->DstPort);
            int idx = find_flow_by_client(dst_client_ip, dst_client_port);
            if (idx < 0) {
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }

            // rewrite source (proxy -> original server)
            ip_header->SrcAddr = flows[idx].orig_dst_ip;
            tcp_header->SrcPort = htons(flows[idx].orig_dst_port);
            flows[idx].last_seen = time(NULL);

            uint32_t client_ip_host = ntohl(dst_client_ip);
            uint32_t orig_server_ip_host = ntohl(flows[idx].orig_dst_ip);
            uint16_t orig_server_port = flows[idx].orig_dst_port;

            printf("[IN-TCP]  : %s:%u -> %u.%u.%u.%u:%u   (rewriting src -> %u.%u.%u.%u:%u)\n",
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

            WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        if (ip_proto == IPPROTO_UDP && udp_header != NULL) {
            dst_client_port = ntohs(udp_header->DstPort);
            int idx = find_flow_by_client(dst_client_ip, dst_client_port);
            if (idx < 0) {
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }

            // rewrite source (proxy -> original server)
            ip_header->SrcAddr = flows[idx].orig_dst_ip;
            udp_header->SrcPort = htons(flows[idx].orig_dst_port);
            flows[idx].last_seen = time(NULL);

            uint32_t client_ip_host = ntohl(dst_client_ip);
            uint32_t orig_server_ip_host = ntohl(flows[idx].orig_dst_ip);
            uint16_t orig_server_port = flows[idx].orig_dst_port;

            printf("[IN-UDP]  : %s:%u -> %u.%u.%u.%u:%u   (rewriting src -> %u.%u.%u.%u:%u)\n",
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

            WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        // default reinject
        WinDivertSend(handle, packet, packet_len, NULL, &addr);
    }
    return 0;
}

int main(void)
{
    HANDLE hOut = INVALID_HANDLE_VALUE, hIn = INVALID_HANDLE_VALUE;
    char filter_out[512];
    char filter_in[512];
    DWORD tid;
    HANDLE thOut = NULL, thIn = NULL;

    InitializeSRWLock(&flows_lock);

    // Build filters: outbound TCP/UDP except packets already to proxy, and inbound TCP/UDP from proxy IP
    // Note: use ip.DstAddr for IPv4 only. IPv6 not handled in this example.
    sprintf(filter_out, "outbound and ip and (tcp or udp) and not ip.DstAddr == %s and not ip.SrcAddr == %s", PROXY_IP_STR, "127.0.0.1");
    sprintf(filter_in, "inbound and ip and (tcp or udp) and ip.SrcAddr == %s", PROXY_IP_STR);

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
    WinDivertClose(hOut);
    WinDivertClose(hIn);

    return 0;
}
