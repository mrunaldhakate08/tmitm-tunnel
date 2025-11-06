/*
 * windivert_mitm_redirect_ipv4_ipv6.c - OPTIMIZED VERSION
 *
 * WinDivert-based redirector that forwards outbound TCP and UDP
 * connections to a transparent MITM proxy and rewrites inbound
 * responses back to the original destination.
 *
 * OPTIMIZATIONS:
 * - Hash table instead of linear search (O(1) vs O(n))
 * - Combined lookup+update operations (single search instead of two)
 * - Removed unnecessary printf() calls from hot path
 * - Thread-safe with SRW locks
 *
 * Build (MSVC):
 *   cl /Ox /MD temp1.c WinDivert.lib
 * Build (MinGW):
 *   gcc -O2 -o temp1.exe temp1.c -lWinDivert -lws2_32
 *
 * WARNING: Use only on systems/networks you own or have permission to test.
 */

#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include "windivert.h"

#pragma comment(lib, "Ws2_32.lib")

 // ----- CONFIGURE THESE -----
 // IPv4 proxy address (where your Go proxy server is running)
#define PROXY_ADDR_V4_STR "1.1.1.1"

// IPv6 proxy address (set to IPv6 address if proxy supports IPv6, or "::" to disable IPv6 redirection)
// Example: "2001:db8::1" or "::" to disable
#define PROXY_ADDR_V6_STR "::"

// Port on proxy where you want to redirect traffic
#define PROXY_PORT 8080

// Debug mode - set to 1 to enable verbose logging (slower but helpful for debugging)
#define DEBUG_MODE 0

// Timing mode - set to 1 to enable timing measurements for performance analysis
#define TIMING_MODE 1

// Hash table size (must be power of 2 for efficient modulo)
#define HASH_TABLE_SIZE 65536  // 2^16
#define HASH_MASK (HASH_TABLE_SIZE - 1)

// Flow timeout
#define FLOW_TIMEOUT_SECONDS 300 // 5 minutes

// ---------------------------

typedef enum { ADDR_V4 = AF_INET, ADDR_V6 = AF_INET6 } addr_family_t;

typedef struct flow_t {
    int used;
    addr_family_t family; // AF_INET or AF_INET6
    union {
        uint32_t v4;      // network order
        uint8_t v6[16];   // network order bytes
    } client_addr;
    uint16_t client_port;    // host order

    union {
        uint32_t v4;      // network order
        uint8_t v6[16];   // network order bytes
    } orig_dst;
    uint16_t orig_dst_port;  // host order

    time_t last_seen;

    // Hash table chaining
    struct flow_t* next;
} flow_t;

// Hash table with chaining
static flow_t* hash_table[HASH_TABLE_SIZE];
static SRWLOCK hash_locks[HASH_TABLE_SIZE];  // Per-bucket locks for better concurrency

// Parsed proxy addresses (network order)
static uint32_t proxy_v4 = 0;      // 0 == not set
static uint8_t proxy_v6[16] = { 0 };
static int has_proxy_v4 = 0;
static int has_proxy_v6 = 0;

// Free list for flow reuse
static flow_t* free_list = NULL;
static SRWLOCK free_list_lock;
static int allocated_count = 0;
#define MAX_ALLOCATED_FLOWS 65536

// Hash function for IPv4: hash(client_ip:client_port)
static uint32_t hash_v4(uint32_t client_ip, uint16_t client_port)
{
    // Simple hash: combine IP and port
    uint32_t hash = client_ip;
    hash ^= ((uint32_t)client_port << 16) | client_port;
    hash ^= hash >> 16;
    hash ^= hash >> 8;
    return hash & HASH_MASK;
}

// Hash function for IPv6: hash(client_ip:client_port)
static uint32_t hash_v6(const uint8_t* client_ip, uint16_t client_port)
{
    // Simple hash: use first 4 bytes of IPv6 address + port
    uint32_t hash = *((uint32_t*)client_ip);
    hash ^= ((uint32_t)client_port << 16) | client_port;
    hash ^= hash >> 16;
    hash ^= hash >> 8;
    return hash & HASH_MASK;
}

// Allocate a new flow entry
static flow_t* alloc_flow(void)
{
    flow_t* flow = NULL;

    AcquireSRWLockExclusive(&free_list_lock);

    // Try free list first
    if (free_list != NULL) {
        flow = free_list;
        free_list = flow->next;
        flow->next = NULL;
    }
    // Otherwise allocate new (if under limit)
    else if (allocated_count < MAX_ALLOCATED_FLOWS) {
        flow = (flow_t*)malloc(sizeof(flow_t));
        if (flow) {
            allocated_count++;
        }
    }

    ReleaseSRWLockExclusive(&free_list_lock);

    if (flow) {
        memset(flow, 0, sizeof(flow_t));
        flow->next = NULL;  // Ensure next is NULL
    }

    return flow;
}

// Free a flow entry (add to free list)
static void free_flow(flow_t* flow)
{
    if (!flow) return;

    // Clear the flow data before adding to free list
    flow->used = 0;
    flow->family = 0;
    memset(&flow->client_addr, 0, sizeof(flow->client_addr));
    memset(&flow->orig_dst, 0, sizeof(flow->orig_dst));
    flow->client_port = 0;
    flow->orig_dst_port = 0;
    flow->last_seen = 0;

    AcquireSRWLockExclusive(&free_list_lock);
    flow->next = free_list;  // Link to free list
    free_list = flow;
    ReleaseSRWLockExclusive(&free_list_lock);
}

// Helper: parse textual address into v4 or v6. Returns AF_INET/AF_INET6 on success, 0 on failure.
static int parse_addr(const char* s, uint32_t* out_v4, uint8_t out_v6[16])
{
    if (s == NULL || s[0] == '\0') return 0;

    // try v4 first
    IN_ADDR in4;
    if (InetPtonA(AF_INET, s, &in4) == 1) {
        if (out_v4) *out_v4 = in4.S_un.S_addr; // already network order
        return AF_INET;
    }

    IN6_ADDR in6;
    if (InetPtonA(AF_INET6, s, &in6) == 1) {
        if (out_v6) memcpy(out_v6, &in6.u.Byte, 16);
        return AF_INET6;
    }

    return 0;
}

// Add or update mapping for client -> original destination (thread-safe, O(1) average).
static int add_or_update_flow(addr_family_t family,
    const void* client_addr, uint16_t client_port,
    const void* orig_dst_addr, uint16_t orig_dst_port)
{
    time_t now = time(NULL);
    uint32_t bucket_idx;
    flow_t* flow = NULL;
    flow_t* prev = NULL;

    // Calculate hash bucket
    if (family == ADDR_V4) {
        uint32_t ca = *((uint32_t*)client_addr);
        bucket_idx = hash_v4(ca, client_port);

        AcquireSRWLockExclusive(&hash_locks[bucket_idx]);

        // Search bucket for existing flow
        for (flow = hash_table[bucket_idx]; flow != NULL; prev = flow, flow = flow->next) {
            if (!flow->used) continue;
            if (flow->family != ADDR_V4) continue;
            if (flow->client_addr.v4 == ca && flow->client_port == client_port) {
                // Found existing flow - update it
                flow->orig_dst.v4 = *((uint32_t*)orig_dst_addr);
                flow->orig_dst_port = orig_dst_port;
                flow->last_seen = now;
                ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
                return 0;
            }
        }

        // Not found - allocate new flow
        flow = alloc_flow();
        if (!flow) {
            ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
            return -1;
        }

        flow->used = 1;
        flow->family = ADDR_V4;
        flow->client_addr.v4 = ca;
        flow->orig_dst.v4 = *((uint32_t*)orig_dst_addr);
        flow->client_port = client_port;
        flow->orig_dst_port = orig_dst_port;
        flow->last_seen = now;

        // Add to bucket (head insertion)
        flow->next = hash_table[bucket_idx];
        hash_table[bucket_idx] = flow;

        ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
        return 0;
    }
    else {
        // IPv6
        const uint8_t* ca = (const uint8_t*)client_addr;
        bucket_idx = hash_v6(ca, client_port);

        AcquireSRWLockExclusive(&hash_locks[bucket_idx]);

        // Search bucket for existing flow
        for (flow = hash_table[bucket_idx]; flow != NULL; prev = flow, flow = flow->next) {
            if (!flow->used) continue;
            if (flow->family != ADDR_V6) continue;
            if (memcmp(flow->client_addr.v6, ca, 16) == 0 && flow->client_port == client_port) {
                // Found existing flow - update it
                memcpy(flow->orig_dst.v6, orig_dst_addr, 16);
                flow->orig_dst_port = orig_dst_port;
                flow->last_seen = now;
                ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
                return 0;
            }
        }

        // Not found - allocate new flow
        flow = alloc_flow();
        if (!flow) {
            ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
            return -1;
        }

        flow->used = 1;
        flow->family = ADDR_V6;
        memcpy(flow->client_addr.v6, ca, 16);
        memcpy(flow->orig_dst.v6, orig_dst_addr, 16);
        flow->client_port = client_port;
        flow->orig_dst_port = orig_dst_port;
        flow->last_seen = now;

        // Add to bucket (head insertion)
        flow->next = hash_table[bucket_idx];
        hash_table[bucket_idx] = flow;

        ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
        return 0;
    }
}

// Get flow copy by client AND update last_seen (thread-safe, O(1) average, combined operation).
// Returns 0 and fills out if found; -1 otherwise.
static int get_flow_copy_and_update(addr_family_t family,
    const void* client_addr, uint16_t client_port, flow_t* out)
{
    uint32_t bucket_idx;
    flow_t* flow = NULL;
    time_t now = time(NULL);

    // Calculate hash bucket
    if (family == ADDR_V4) {
        uint32_t ca = *((uint32_t*)client_addr);
        bucket_idx = hash_v4(ca, client_port);

        AcquireSRWLockExclusive(&hash_locks[bucket_idx]);  // Exclusive for update

        for (flow = hash_table[bucket_idx]; flow != NULL; flow = flow->next) {
            if (!flow->used) continue;
            if (flow->family != ADDR_V4) continue;
            if (flow->client_addr.v4 == ca && flow->client_port == client_port) {
                // Found - copy and update last_seen in one operation
                if (out) *out = *flow;
                flow->last_seen = now;  // UPDATE HERE - no second search needed!
                ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
                return 0;
            }
        }

        ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
        return -1;
    }
    else {
        // IPv6
        const uint8_t* ca = (const uint8_t*)client_addr;
        bucket_idx = hash_v6(ca, client_port);

        AcquireSRWLockExclusive(&hash_locks[bucket_idx]);  // Exclusive for update

        for (flow = hash_table[bucket_idx]; flow != NULL; flow = flow->next) {
            if (!flow->used) continue;
            if (flow->family != ADDR_V6) continue;
            if (memcmp(flow->client_addr.v6, ca, 16) == 0 && flow->client_port == client_port) {
                // Found - copy and update last_seen in one operation
                if (out) *out = *flow;
                flow->last_seen = now;  // UPDATE HERE - no second search needed!
                ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
                return 0;
            }
        }

        ReleaseSRWLockExclusive(&hash_locks[bucket_idx]);
        return -1;
    }
}

static void cleanup_expired_flows(void)
{
    int i;
    time_t now = time(NULL);
    flow_t* flow = NULL;
    flow_t* prev = NULL;
    flow_t* next = NULL;

    // Clean up each bucket
    for (i = 0; i < HASH_TABLE_SIZE; ++i) {
        AcquireSRWLockExclusive(&hash_locks[i]);

        flow = hash_table[i];
        prev = NULL;

        while (flow != NULL) {
            next = flow->next;

            if (flow->used && (now - flow->last_seen) > FLOW_TIMEOUT_SECONDS) {
                // Remove from bucket
                if (prev == NULL) {
                    hash_table[i] = next;
                }
                else {
                    prev->next = next;
                }

                // Free the flow
                flow->next = NULL;
                free_flow(flow);
            }
            else {
                prev = flow;
            }

            flow = next;
        }

        ReleaseSRWLockExclusive(&hash_locks[i]);
    }
}

// Thread: handle outbound traffic -> rewrite dst to proxy (IPv4 & IPv6)
DWORD WINAPI outbound_thread(LPVOID arg)
{
    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;

#if TIMING_MODE
    LARGE_INTEGER freq, start_recv, end_recv, start_parse, end_parse, start_flow, end_flow, start_send, end_send;
    QueryPerformanceFrequency(&freq);
    double recv_time = 0, parse_time = 0, flow_time = 0, send_time = 0;
    int packet_count = 0;
#endif

    while (1) {
#if TIMING_MODE
        QueryPerformanceCounter(&start_recv);
#endif
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            Sleep(1);
            continue;
        }
#if TIMING_MODE
        QueryPerformanceCounter(&end_recv);
        recv_time = (double)(end_recv.QuadPart - start_recv.QuadPart) * 1000.0 / freq.QuadPart;
#endif

#if TIMING_MODE
        QueryPerformanceCounter(&start_parse);
#endif
        PWINDIVERT_IPHDR ip_header = NULL;
        PWINDIVERT_IPV6HDR ip6_header = NULL;
        UINT8 ip_proto = 0;
        PWINDIVERT_TCPHDR tcp_header = NULL;
        PWINDIVERT_UDPHDR udp_header = NULL;
        PVOID payload = NULL;
        UINT payload_len = 0;
        PVOID icmp_payload = NULL;
        UINT icmp_payload_len = 0;

        if (!WinDivertHelperParsePacket(
            packet, packet_len,
            &ip_header, &ip6_header, &ip_proto,
            NULL, NULL,
            &tcp_header, &udp_header,
            &payload, &payload_len,
            &icmp_payload, &icmp_payload_len)) {
            // not IP/TCP/UDP - reinject untouched
#if TIMING_MODE
            QueryPerformanceCounter(&end_parse);
            parse_time = (double)(end_parse.QuadPart - start_parse.QuadPart) * 1000.0 / freq.QuadPart;
            QueryPerformanceCounter(&start_send);
#endif
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
#if TIMING_MODE
            QueryPerformanceCounter(&end_send);
            send_time = (double)(end_send.QuadPart - start_send.QuadPart) * 1000.0 / freq.QuadPart;
            fprintf(stderr, "[TIMING-OUT] Recv: %.3fms, Parse: %.3fms, Send: %.3fms, Total: %.3fms\n",
                recv_time, parse_time, send_time, recv_time + parse_time + send_time);
#endif
            continue;
        }
#if TIMING_MODE
        QueryPerformanceCounter(&end_parse);
        parse_time = (double)(end_parse.QuadPart - start_parse.QuadPart) * 1000.0 / freq.QuadPart;
#endif

        // IPv4 path
        if (ip_header != NULL) {
            if ((ip_proto == IPPROTO_TCP && tcp_header != NULL) || (ip_proto == IPPROTO_UDP && udp_header != NULL)) {
                uint32_t orig_dst = ip_header->DstAddr; // network order
                uint32_t client_ip = ip_header->SrcAddr; // network order

                // CRITICAL: Skip packets FROM proxy server (avoid loops)
                if (has_proxy_v4 && client_ip == proxy_v4) {
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }

                // Skip packets already going TO proxy (should be filtered, but double-check)
                if (has_proxy_v4 && orig_dst == proxy_v4) {
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }

                uint16_t orig_dst_port = 0;
                uint16_t client_port = 0;

                if (ip_proto == IPPROTO_TCP) {
                    orig_dst_port = ntohs(tcp_header->DstPort);
                    client_port = ntohs(tcp_header->SrcPort);
                }
                else {
                    orig_dst_port = ntohs(udp_header->DstPort);
                    client_port = ntohs(udp_header->SrcPort);

                    // CRITICAL: Skip DNS queries (UDP port 53) - DNS must work for internet
                    if (orig_dst_port == 53) {
                        WinDivertSend(handle, packet, packet_len, NULL, &addr);
                        continue;
                    }
                }

                // Map client -> original dst (fast hash table lookup)
#if TIMING_MODE
                QueryPerformanceCounter(&start_flow);
#endif
                if (add_or_update_flow(ADDR_V4, &client_ip, client_port, &orig_dst, orig_dst_port) < 0) {
                    // Flow allocation failed - reinject without modification
                    fprintf(stderr, "WARNING: Failed to add flow for client, reinjecting packet\n");
#if TIMING_MODE
                    QueryPerformanceCounter(&end_flow);
                    flow_time = (double)(end_flow.QuadPart - start_flow.QuadPart) * 1000.0 / freq.QuadPart;
                    QueryPerformanceCounter(&start_send);
#endif
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
#if TIMING_MODE
                    QueryPerformanceCounter(&end_send);
                    send_time = (double)(end_send.QuadPart - start_send.QuadPart) * 1000.0 / freq.QuadPart;
                    fprintf(stderr, "[TIMING-OUT-ERR] Recv: %.3fms, Parse: %.3fms, Flow: %.3fms, Send: %.3fms, Total: %.3fms\n",
                        recv_time, parse_time, flow_time, send_time, recv_time + parse_time + flow_time + send_time);
#endif
                    continue;
                }
#if TIMING_MODE
                QueryPerformanceCounter(&end_flow);
                flow_time = (double)(end_flow.QuadPart - start_flow.QuadPart) * 1000.0 / freq.QuadPart;
#endif

#if DEBUG_MODE
                fprintf(stderr, "[DEBUG] Added flow: client port %u -> orig %u.%u.%u.%u:%u\n",
                    (unsigned)client_port,
                    (unsigned)((ntohl(client_ip) >> 24) & 0xFF),
                    (unsigned)((ntohl(client_ip) >> 16) & 0xFF),
                    (unsigned)((ntohl(client_ip) >> 8) & 0xFF),
                    (unsigned)(ntohl(client_ip) & 0xFF),
                    (unsigned)orig_dst_port);
#endif

                // rewrite destination to proxy (IPv4) if available
                if (has_proxy_v4) {
                    ip_header->DstAddr = proxy_v4;
                    if (ip_proto == IPPROTO_TCP) tcp_header->DstPort = htons((uint16_t)PROXY_PORT);
                    else udp_header->DstPort = htons((uint16_t)PROXY_PORT);

                    if (!WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0)) {
                        fprintf(stderr, "ERROR: CalcChecksums failed (outbound ipv4): %u\n", GetLastError());
                    }
#if TIMING_MODE
                    QueryPerformanceCounter(&start_send);
#endif
                    if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                        DWORD err = GetLastError();
                        fprintf(stderr, "ERROR: WinDivertSend failed (outbound ipv4): %u\n", err);
                    }
#if TIMING_MODE
                    QueryPerformanceCounter(&end_send);
                    send_time = (double)(end_send.QuadPart - start_send.QuadPart) * 1000.0 / freq.QuadPart;
                    packet_count++;
                    if (packet_count % 10 == 0 || recv_time > 1.0 || parse_time > 1.0 || flow_time > 1.0 || send_time > 1.0) {
                        fprintf(stderr, "[TIMING-OUT-v4] Recv: %.3fms, Parse: %.3fms, Flow: %.3fms, Send: %.3fms, Total: %.3fms\n",
                            recv_time, parse_time, flow_time, send_time, recv_time + parse_time + flow_time + send_time);
                    }
#endif
                    // REMOVED: printf() calls - too slow for hot path
                    continue;
                }
                else {
                    // no proxy v4 configured -> reinject
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }
            }
            else {
                // not TCP/UDP or missing header
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }
        }

        // IPv6 path
        if (ip6_header != NULL) {
            if ((ip_proto == IPPROTO_TCP && tcp_header != NULL) || (ip_proto == IPPROTO_UDP && udp_header != NULL)) {
                uint8_t orig_dst_v6[16];
                uint8_t client_v6[16];
                // WINDIVERT_IPV6HDR defines SrcAddr and DstAddr as UINT32[4] in network byte order
                memcpy(orig_dst_v6, ip6_header->DstAddr, 16);
                memcpy(client_v6, ip6_header->SrcAddr, 16);

                // CRITICAL: Skip packets FROM proxy server (avoid loops)
                if (has_proxy_v6 && memcmp(client_v6, proxy_v6, 16) == 0) {
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }

                // Skip packets already going TO proxy
                if (has_proxy_v6 && memcmp(orig_dst_v6, proxy_v6, 16) == 0) {
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }

                uint16_t orig_dst_port = 0;
                uint16_t client_port = 0;
                if (ip_proto == IPPROTO_TCP) {
                    orig_dst_port = ntohs(tcp_header->DstPort);
                    client_port = ntohs(tcp_header->SrcPort);
                }
                else {
                    orig_dst_port = ntohs(udp_header->DstPort);
                    client_port = ntohs(udp_header->SrcPort);

                    // CRITICAL: Skip DNS queries (UDP port 53) - DNS must work for internet
                    if (orig_dst_port == 53) {
                        WinDivertSend(handle, packet, packet_len, NULL, &addr);
                        continue;
                    }
                }

                if (add_or_update_flow(ADDR_V6, client_v6, client_port, orig_dst_v6, orig_dst_port) < 0) {
                    // Flow allocation failed - reinject without modification
                    fprintf(stderr, "WARNING: Failed to add flow for client (IPv6), reinjecting packet\n");
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }

                // rewrite to IPv6 proxy if available
                if (has_proxy_v6) {
                    memcpy(ip6_header->DstAddr, proxy_v6, 16);
                    if (ip_proto == IPPROTO_TCP) tcp_header->DstPort = htons((uint16_t)PROXY_PORT);
                    else udp_header->DstPort = htons((uint16_t)PROXY_PORT);

                    if (!WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0)) {
                        fprintf(stderr, "CalcChecksums failed (outbound ipv6): %u\n", GetLastError());
                    }
                    if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                        fprintf(stderr, "WinDivertSend failed (outbound ipv6): %u\n", GetLastError());
                    }
                    // REMOVED: printf() calls - too slow for hot path
                    continue;
                }
                else {
                    // no proxy v6 configured -> reinject
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }
            }
            else {
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }
        }

        // Fallback reinject
        WinDivertSend(handle, packet, packet_len, NULL, &addr);
    }
    return 0;
}


// Thread: handle inbound traffic from proxy -> rewrite src back to original server (IPv4 & IPv6)
DWORD WINAPI inbound_thread(LPVOID arg)
{
    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;

#if TIMING_MODE
    LARGE_INTEGER freq, start_recv, end_recv, start_parse, end_parse, start_flow, end_flow, start_send, end_send;
    QueryPerformanceFrequency(&freq);
    double recv_time = 0, parse_time = 0, flow_time = 0, send_time = 0;
    int packet_count = 0;
#endif

    while (1) {
#if TIMING_MODE
        QueryPerformanceCounter(&start_recv);
#endif
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            Sleep(1);
            continue;
        }
#if TIMING_MODE
        QueryPerformanceCounter(&end_recv);
        recv_time = (double)(end_recv.QuadPart - start_recv.QuadPart) * 1000.0 / freq.QuadPart;
        QueryPerformanceCounter(&start_parse);
#endif

        PWINDIVERT_IPHDR ip_header = NULL;
        PWINDIVERT_IPV6HDR ip6_header = NULL;
        UINT8 ip_proto = 0;
        PWINDIVERT_TCPHDR tcp_header = NULL;
        PWINDIVERT_UDPHDR udp_header = NULL;
        PVOID payload = NULL;
        UINT payload_len = 0;
        PVOID icmp_payload = NULL;
        UINT icmp_payload_len = 0;

        if (!WinDivertHelperParsePacket(
            packet, packet_len,
            &ip_header, &ip6_header, &ip_proto,
            NULL, NULL,
            &tcp_header, &udp_header,
            &payload, &payload_len,
            &icmp_payload, &icmp_payload_len)) {
#if TIMING_MODE
            QueryPerformanceCounter(&end_parse);
            parse_time = (double)(end_parse.QuadPart - start_parse.QuadPart) * 1000.0 / freq.QuadPart;
            QueryPerformanceCounter(&start_send);
#endif
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
#if TIMING_MODE
            QueryPerformanceCounter(&end_send);
            send_time = (double)(end_send.QuadPart - start_send.QuadPart) * 1000.0 / freq.QuadPart;
            fprintf(stderr, "[TIMING-IN] Recv: %.3fms, Parse: %.3fms, Send: %.3fms, Total: %.3fms\n",
                recv_time, parse_time, send_time, recv_time + parse_time + send_time);
#endif
            continue;
        }
#if TIMING_MODE
        QueryPerformanceCounter(&end_parse);
        parse_time = (double)(end_parse.QuadPart - start_parse.QuadPart) * 1000.0 / freq.QuadPart;
#endif

        // IPv4 inbound (any server -> client, potentially from proxy)
        if (ip_header != NULL) {
            if ((ip_proto == IPPROTO_TCP && tcp_header != NULL) || (ip_proto == IPPROTO_UDP && udp_header != NULL)) {
                // Check if this packet is destined for a client we're tracking
                // This works even if packets are NAT'd through router
                uint32_t dst_client_ip = ip_header->DstAddr; // network order
                uint16_t dst_client_port = (ip_proto == IPPROTO_TCP) ? ntohs(tcp_header->DstPort) : ntohs(udp_header->DstPort);

                // Get flow copy AND update last_seen in ONE operation (fast hash table lookup)
#if TIMING_MODE
                QueryPerformanceCounter(&start_flow);
#endif
                flow_t fcopy;
                if (get_flow_copy_and_update(ADDR_V4, &dst_client_ip, dst_client_port, &fcopy) < 0) {
                    // no mapping -> reinject (this is normal for non-proxied traffic)
#if TIMING_MODE
                    QueryPerformanceCounter(&end_flow);
                    flow_time = (double)(end_flow.QuadPart - start_flow.QuadPart) * 1000.0 / freq.QuadPart;
                    QueryPerformanceCounter(&start_send);
#endif
#if DEBUG_MODE
                    fprintf(stderr, "[DEBUG] Flow not found for inbound packet: client port %u\n", (unsigned)dst_client_port);
#endif
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
#if TIMING_MODE
                    QueryPerformanceCounter(&end_send);
                    send_time = (double)(end_send.QuadPart - start_send.QuadPart) * 1000.0 / freq.QuadPart;
                    fprintf(stderr, "[TIMING-IN-NF] Recv: %.3fms, Parse: %.3fms, Flow: %.3fms, Send: %.3fms, Total: %.3fms\n",
                        recv_time, parse_time, flow_time, send_time, recv_time + parse_time + flow_time + send_time);
#endif
                    continue;
                }
#if TIMING_MODE
                QueryPerformanceCounter(&end_flow);
                flow_time = (double)(end_flow.QuadPart - start_flow.QuadPart) * 1000.0 / freq.QuadPart;
#endif

#if DEBUG_MODE
                fprintf(stderr, "[DEBUG] Found flow for inbound: client port %u -> orig %u.%u.%u.%u:%u\n",
                    (unsigned)dst_client_port,
                    (unsigned)((ntohl(fcopy.orig_dst.v4) >> 24) & 0xFF),
                    (unsigned)((ntohl(fcopy.orig_dst.v4) >> 16) & 0xFF),
                    (unsigned)((ntohl(fcopy.orig_dst.v4) >> 8) & 0xFF),
                    (unsigned)(ntohl(fcopy.orig_dst.v4) & 0xFF),
                    (unsigned)fcopy.orig_dst_port);
#endif

                // rewrite source back to original server IP/port from flow copy
                ip_header->SrcAddr = fcopy.orig_dst.v4;
                if (ip_proto == IPPROTO_TCP) tcp_header->SrcPort = htons(fcopy.orig_dst_port);
                else udp_header->SrcPort = htons(fcopy.orig_dst_port);

                // NOTE: last_seen already updated by get_flow_copy_and_update() - no second search needed!

                if (!WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0)) {
                    fprintf(stderr, "ERROR: CalcChecksums failed (inbound ipv4): %u\n", GetLastError());
                }
#if TIMING_MODE
                QueryPerformanceCounter(&start_send);
#endif
                if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                    DWORD err = GetLastError();
                    fprintf(stderr, "ERROR: WinDivertSend failed (inbound ipv4): %u\n", err);
                }
#if TIMING_MODE
                QueryPerformanceCounter(&end_send);
                send_time = (double)(end_send.QuadPart - start_send.QuadPart) * 1000.0 / freq.QuadPart;
                packet_count++;
                if (packet_count % 10 == 0 || recv_time > 1.0 || parse_time > 1.0 || flow_time > 1.0 || send_time > 1.0) {
                    fprintf(stderr, "[TIMING-IN-v4] Recv: %.3fms, Parse: %.3fms, Flow: %.3fms, Send: %.3fms, Total: %.3fms\n",
                        recv_time, parse_time, flow_time, send_time, recv_time + parse_time + flow_time + send_time);
                }
#endif
                // REMOVED: printf() calls - too slow for hot path
                continue;
            }
            else {
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }
        }

        // IPv6 inbound (any server -> client, potentially from proxy)
        if (ip6_header != NULL) {
            if ((ip_proto == IPPROTO_TCP && tcp_header != NULL) || (ip_proto == IPPROTO_UDP && udp_header != NULL)) {
                // Check if this packet is destined for a client we're tracking
                // This works even if packets are NAT'd
                uint8_t dst_client_v6[16];
                memcpy(dst_client_v6, ip6_header->DstAddr, 16);
                uint16_t dst_client_port = (ip_proto == IPPROTO_TCP) ? ntohs(tcp_header->DstPort) : ntohs(udp_header->DstPort);

                // Get flow copy AND update last_seen in ONE operation (fast hash table lookup)
                flow_t fcopy;
                if (get_flow_copy_and_update(ADDR_V6, dst_client_v6, dst_client_port, &fcopy) < 0) {
                    WinDivertSend(handle, packet, packet_len, NULL, &addr);
                    continue;
                }

                // rewrite source back to original server (v6)
                memcpy(ip6_header->SrcAddr, fcopy.orig_dst.v6, 16);
                if (ip_proto == IPPROTO_TCP) tcp_header->SrcPort = htons(fcopy.orig_dst_port);
                else udp_header->SrcPort = htons(fcopy.orig_dst_port);

                // NOTE: last_seen already updated by get_flow_copy_and_update() - no second search needed!

                if (!WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0)) {
                    fprintf(stderr, "CalcChecksums failed (inbound ipv6): %u\n", GetLastError());
                }
                if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                    fprintf(stderr, "WinDivertSend failed (inbound ipv6): %u\n", GetLastError());
                }
                // REMOVED: printf() calls - too slow for hot path
                continue;
            }
            else {
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }
        }

        // default reinject
        WinDivertSend(handle, packet, packet_len, NULL, &addr);
    }

    return 0;
}


BOOL running = TRUE;

BOOL WINAPI ctrl_handler(DWORD event)
{
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT ||
        event == CTRL_CLOSE_EVENT || event == CTRL_SHUTDOWN_EVENT) {
        running = FALSE;
        return TRUE;
    }
    return FALSE;
}

int main(void)
{
    HANDLE h = INVALID_HANDLE_VALUE;
    char filter[1024];
    DWORD tid;
    HANDLE thrOut = NULL, thrIn = NULL;
    int i;

    // Initialize hash table locks and ensure hash table is NULL-initialized
    memset(hash_table, 0, sizeof(hash_table));  // Ensure all buckets are NULL
    for (i = 0; i < HASH_TABLE_SIZE; ++i) {
        InitializeSRWLock(&hash_locks[i]);
    }
    InitializeSRWLock(&free_list_lock);

    // Parse IPv4 proxy address
    {
        uint32_t v4tmp = 0;
        if (parse_addr(PROXY_ADDR_V4_STR, &v4tmp, NULL) == AF_INET) {
            proxy_v4 = v4tmp;
            has_proxy_v4 = 1;
            printf("Configured proxy (IPv4): ");
            uint32_t ip_host = ntohl(proxy_v4);
            printf("%u.%u.%u.%u:%u\n",
                (unsigned)((ip_host >> 24) & 0xFF),
                (unsigned)((ip_host >> 16) & 0xFF),
                (unsigned)((ip_host >> 8) & 0xFF),
                (unsigned)(ip_host & 0xFF),
                (unsigned)PROXY_PORT);
        }
        else {
            fprintf(stderr, "ERROR: Invalid IPv4 proxy address: %s\n", PROXY_ADDR_V4_STR);
            return 1;
        }
    }

    // Parse IPv6 proxy address (if configured)
    if (PROXY_ADDR_V6_STR && PROXY_ADDR_V6_STR[0] != '\0' && strcmp(PROXY_ADDR_V6_STR, "::") != 0) {
        uint8_t v6tmp[16] = { 0 };
        if (parse_addr(PROXY_ADDR_V6_STR, NULL, v6tmp) == AF_INET6) {
            memcpy(proxy_v6, v6tmp, 16);
            has_proxy_v6 = 1;
            char buf[INET6_ADDRSTRLEN];
            IN6_ADDR tmp;
            memcpy(&tmp.u.Byte, proxy_v6, 16);
            InetNtopA(AF_INET6, &tmp, buf, sizeof(buf));
            printf("Configured proxy (IPv6): %s:%u\n", buf, (unsigned)PROXY_PORT);
        }
        else {
            fprintf(stderr, "WARNING: Invalid IPv6 proxy address: %s (IPv6 redirection disabled)\n", PROXY_ADDR_V6_STR);
        }
    }

    // Build separate filters for each scenario (8 filters total)
    // Outbound: exclude packets already going to proxy, packets from proxy, and packets from localhost
    // Inbound: match ALL inbound TCP/UDP packets - we'll check flow table to determine if they need rewriting
    // This handles NAT scenarios where packets come from router IP, not proxy IP
    char proxy_ipv4_outbound[128] = "";
    char proxy_ipv6_outbound[128] = "";

    // Build outbound exclusion filters (exclude packets going to proxy AND packets from proxy)
    if (has_proxy_v4) {
        uint32_t ip_host = ntohl(proxy_v4);
        snprintf(proxy_ipv4_outbound, sizeof(proxy_ipv4_outbound),
            " and not ip.DstAddr == %u.%u.%u.%u and not ip.SrcAddr == %u.%u.%u.%u",
            (unsigned)((ip_host >> 24) & 0xFF),
            (unsigned)((ip_host >> 16) & 0xFF),
            (unsigned)((ip_host >> 8) & 0xFF),
            (unsigned)(ip_host & 0xFF),
            (unsigned)((ip_host >> 24) & 0xFF),
            (unsigned)((ip_host >> 16) & 0xFF),
            (unsigned)((ip_host >> 8) & 0xFF),
            (unsigned)(ip_host & 0xFF));
    }

    if (has_proxy_v6) {
        char buf[INET6_ADDRSTRLEN];
        IN6_ADDR tmp;
        memcpy(&tmp.u.Byte, proxy_v6, 16);
        InetNtopA(AF_INET6, &tmp, buf, sizeof(buf));
        snprintf(proxy_ipv6_outbound, sizeof(proxy_ipv6_outbound),
            " and not ipv6.DstAddr == %s and not ipv6.SrcAddr == %s", buf, buf);
    }

    // Build complete filter with all 8 scenarios
    // Note: Inbound filters don't filter by source IP - we check flow table instead
    // This allows packets from NAT'd router IPs to be processed
    // CRITICAL: Exclude DNS (UDP port 53) - DNS must work for internet
    snprintf(filter, sizeof(filter),
        "(outbound and ip and tcp%s and not ip.SrcAddr == 127.0.0.1) or "
        "(outbound and ipv6 and tcp%s) or "
        "(outbound and ip and udp%s and not ip.SrcAddr == 127.0.0.1 and not udp.DstPort == 53) or "
        "(outbound and ipv6 and udp%s and not udp.DstPort == 53) or "
        "(inbound and ip and tcp) or "
        "(inbound and ipv6 and tcp) or "
        "(inbound and ip and udp and not udp.DstPort == 53) or "
        "(inbound and ipv6 and udp and not udp.DstPort == 53)",
        proxy_ipv4_outbound, proxy_ipv6_outbound,
        proxy_ipv4_outbound, proxy_ipv6_outbound);

    printf("Opening WinDivert handle with filter:\n  %s\n", filter);

    h = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "WinDivertOpen failed: %u\n", GetLastError());
        return 1;
    }

    // Create two threads that both read the same handle: one thread rewrites outbound packets,
    // the other rewrites inbound ones. (This is a simple design — you can also use separate handles
    // or different filtering if you prefer.)
    thrOut = CreateThread(NULL, 0, outbound_thread, h, 0, &tid);
    if (!thrOut) {
        fprintf(stderr, "CreateThread(outbound) failed: %u\n", GetLastError());
        WinDivertClose(h);
        return 1;
    }
    thrIn = CreateThread(NULL, 0, inbound_thread, h, 0, &tid);
    if (!thrIn) {
        fprintf(stderr, "CreateThread(inbound) failed: %u\n", GetLastError());
        CloseHandle(thrOut);
        WinDivertClose(h);
        return 1;
    }

    SetConsoleCtrlHandler(ctrl_handler, TRUE);

    printf("Redirector running (OPTIMIZED: hash table, combined lookup+update, no printf in hot path). Press Ctrl-C to exit.\n");

    while (running) {
        Sleep(5000);
        cleanup_expired_flows();
    }

    // shutdown
    printf("Shutting down...\n");
    // Terminate threads politely (we used global running flag; threads will still be blocked on WinDivertRecv.
    // For production you'd use WinDivertSend to inject a fake packet or use WinDivertRecv with timeout flags).
    // For simplicity, force close handle which will cause threads to exit with error.
    WinDivertClose(h);
    // wait on threads (give a short delay)
    Sleep(200);
    if (thrOut) CloseHandle(thrOut);
    if (thrIn) CloseHandle(thrIn);

    return 0;
}

