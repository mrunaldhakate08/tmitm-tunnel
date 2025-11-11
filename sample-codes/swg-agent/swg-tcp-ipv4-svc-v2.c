/*
 *
 * WinDivert-based TCP redirector that forwards outbound TCP
 * connections to a transparent MITM proxy (29.10.233.12:8080) and
 * rewrites inbound responses back to the original destination.
 *
 * Production-ready WinDivert-based TCP redirector with TCP sequence/ACK adjustments.
 * Features:
 * - Hash map-based flow tracking for O(1) lookups
 * - TCP sequence/ACK number adjustments for transparent proxying
 * - Connection state tracking (SYN, ESTABLISHED, FIN, etc.)
 * - Automatic cleanup of expired connections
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



 * Added Changes to handle service installation and uninstallation */


 #define _CRT_SECURE_NO_WARNINGS
 #define _WINSOCKAPI_ 
 
 #include <winsock2.h>
 #include <windows.h>
 #include <stdio.h>
 #include <stdint.h>
 #include <time.h>
 #include <stdlib.h>
 #include "windivert.h"
 
 #define PROXY_IP_STR "11.11.11.11"
 #define PROXY_PORT 443
 #define MAX_FLOWS 65536 // max number of connection to track
 #define FLOW_TIMEOUT_SECONDS 300 // timeout for a connection 5 mins
 #define HASH_TABLE_SIZE 65536 // hash table size (power of 2 for efficient modulo)
 
  // IPv6 blocking: set to 1 to block IPv6 and force IPv4
 #define BLOCK_IPV6 1
 
 
 // TCP connection states
 typedef enum {
     TCP_STATE_NONE = 0,
     TCP_STATE_SYN_SENT,      // Client sent SYN
     TCP_STATE_SYN_RECEIVED,  // Server sent SYN-ACK
     TCP_STATE_ESTABLISHED,   // Connection established
     TCP_STATE_FIN_WAIT,      // FIN received
     TCP_STATE_CLOSED         // Connection closed
 } tcp_state_t;
 
 typedef struct {
     uint32_t client_ip;    // network order
     uint16_t client_port;  // host order
     uint32_t orig_dst_ip;  // network order
     uint16_t orig_dst_port;// host order
     time_t last_seen;
 
     // TCP sequence/ACK tracking
     tcp_state_t state;
 
     // Client->Proxy direction (outbound)
     uint32_t client_isn;        // Client's initial sequence number
     uint32_t proxy_isn_client; // Proxy's ISN for client direction
     int32_t client_seq_offset;  // Offset: client_seq - proxy_seq (can be negative)
     int32_t client_ack_offset;  // Offset: client_ack - proxy_ack (can be negative)
     uint32_t client_next_seq;  // Next expected client sequence number
     uint32_t proxy_next_seq;   // Next expected proxy sequence number (client->proxy)
 
     // Proxy->Client direction (inbound)
     uint32_t server_isn;        // Server's initial sequence number
     uint32_t proxy_isn_server; // Proxy's ISN for server direction
     int32_t server_seq_offset;  // Offset: proxy_seq - server_seq (can be negative)
     int32_t server_ack_offset;  // Offset: proxy_ack - server_ack (can be negative)
     uint32_t server_next_seq;  // Next expected server sequence number
     uint32_t proxy_next_seq_in; // Next expected proxy sequence number (proxy->client)
 } flow_t;
 
 // Hash map entry (chaining for collision resolution)
 typedef struct flow_map_entry {
     uint64_t key;          // combined key: (client_ip << 32) | client_port
     flow_t flow;
     struct flow_map_entry* next;
 } flow_map_entry_t;
 
 // Hash map structure
 typedef struct {
     flow_map_entry_t* buckets[HASH_TABLE_SIZE];
     size_t count;
 } flow_map_t;
 
 static flow_map_t flows_map;
 static SRWLOCK flows_lock; // lightweight lock
 
 //service Control Handlers
 static SERVICE_STATUS_HANDLE g_statusHandle = NULL;
 static SERVICE_STATUS g_status = { 0 };
 static HANDLE g_stopEvent = NULL;
 
 
 static void ReportServiceEvent(WORD type, DWORD eventId, const char* msg)
 {
     HANDLE hEvent = RegisterEventSourceA(NULL, "WinDivertMITMRedirectService");
     if (hEvent) {
         LPCSTR msgs[1] = { msg };
         ReportEventA(hEvent, type, 0, eventId, NULL, 1, 0, msgs, NULL);
         DeregisterEventSource(hEvent);
     }
 }
 
 
 // helper: convert dotted string to network-order uint32
 static uint32_t parse_ip(const char* s)
 {
     unsigned a, b, c, d;
     if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
     return htonl((a << 24) | (b << 16) | (c << 8) | d);
 }
 
 // Create a key from client_ip and client_port
 static uint64_t make_key(uint32_t client_ip, uint16_t client_port)
 {
     return ((uint64_t)client_ip << 32) | (uint64_t)client_port;
 }
 
 // Hash function for the key
 static size_t hash_key(uint64_t key)
 {
     // Simple hash function (multiplication method)
     return (size_t)(key * 2654435761ULL) & (HASH_TABLE_SIZE - 1);
 }
 
 // Initialize the flow map
 static void init_flow_map(flow_map_t* map)
 {
     size_t i;
     for (i = 0; i < HASH_TABLE_SIZE; ++i) {
         map->buckets[i] = NULL;
     }
     map->count = 0;
 }
 
 // Find flow entry in the map
 static flow_map_entry_t* find_flow_entry(flow_map_t* map, uint64_t key)
 {
     size_t idx = hash_key(key);
     flow_map_entry_t* entry = map->buckets[idx];
 
     while (entry != NULL) {
         if (entry->key == key) {
             return entry;
         }
         entry = entry->next;
     }
     return NULL;
 }
 
 // Add or update flow in the map
 static flow_map_entry_t* add_or_update_flow_entry(flow_map_t* map, uint64_t key, uint32_t orig_dst_ip, uint16_t orig_dst_port)
 {
     size_t idx = hash_key(key);
     flow_map_entry_t* entry = map->buckets[idx];
     time_t now = time(NULL);
 
     // Try to find existing entry
     while (entry != NULL) {
         if (entry->key == key) {
             // Update existing entry (only update destination if not yet established)
             if (entry->flow.state == TCP_STATE_NONE || entry->flow.state == TCP_STATE_SYN_SENT) {
                 entry->flow.orig_dst_ip = orig_dst_ip;
                 entry->flow.orig_dst_port = orig_dst_port;
             }
             entry->flow.last_seen = now;
             return entry;
         }
         entry = entry->next;
     }
 
     // Create new entry
     entry = (flow_map_entry_t*)malloc(sizeof(flow_map_entry_t));
     if (entry == NULL) {
         return NULL; // Out of memory
     }
 
     entry->key = key;
     entry->flow.client_ip = (uint32_t)(key >> 32);
     entry->flow.client_port = (uint16_t)(key & 0xFFFF);
     entry->flow.orig_dst_ip = orig_dst_ip;
     entry->flow.orig_dst_port = orig_dst_port;
     entry->flow.last_seen = now;
 
     // Initialize TCP tracking
     entry->flow.state = TCP_STATE_NONE;
     entry->flow.client_isn = 0;
     entry->flow.proxy_isn_client = 0;
     entry->flow.client_seq_offset = 0;
     entry->flow.client_ack_offset = 0;
     entry->flow.client_next_seq = 0;
     entry->flow.proxy_next_seq = 0;
     entry->flow.server_isn = 0;
     entry->flow.proxy_isn_server = 0;
     entry->flow.server_seq_offset = 0;
     entry->flow.server_ack_offset = 0;
     entry->flow.server_next_seq = 0;
     entry->flow.proxy_next_seq_in = 0;
 
     entry->next = map->buckets[idx];
     map->buckets[idx] = entry;
     map->count++;
 
     return entry;
 }
 
 // Remove expired flows from the map
 static void remove_expired_flows(flow_map_t* map)
 {
     time_t now = time(NULL);
     size_t i;
 
     for (i = 0; i < HASH_TABLE_SIZE; ++i) {
         flow_map_entry_t* entry = map->buckets[i];
         flow_map_entry_t* prev = NULL;
 
         while (entry != NULL) {
             if ((now - entry->flow.last_seen) > FLOW_TIMEOUT_SECONDS) {
                 // Remove expired entry
                 flow_map_entry_t* to_free = entry;
                 if (prev == NULL) {
                     map->buckets[i] = entry->next;
                 }
                 else {
                     prev->next = entry->next;
                 }
                 entry = entry->next;
                 free(to_free);
                 map->count--;
             }
             else {
                 prev = entry;
                 entry = entry->next;
             }
         }
     }
 }
 
 // TCP flag definitions (standard TCP flags)
 #define TCP_FLAG_FIN  0x01
 #define TCP_FLAG_SYN  0x02
 #define TCP_FLAG_RST  0x04
 #define TCP_FLAG_PSH  0x08
 #define TCP_FLAG_ACK  0x10
 #define TCP_FLAG_URG  0x20
 
 // Adjust TCP sequence/ACK numbers for outbound packets (client->proxy)
 static void adjust_tcp_seq_ack_outbound(flow_t* flow, PWINDIVERT_TCPHDR tcp_header, UINT payload_len)
 {
     uint32_t client_seq = ntohl(tcp_header->SeqNum);
     uint32_t client_ack = ntohl(tcp_header->AckNum);
 
     // Handle SYN packet (connection initiation)
     if (tcp_header->Syn && !tcp_header->Ack) {
         // Client is sending SYN
         if (flow->state == TCP_STATE_NONE) {
             flow->client_isn = client_seq;
             // Generate a random ISN for the proxy (simplified: use a hash of client ISN)
             flow->proxy_isn_client = (client_seq * 2654435761UL) & 0xFFFFFFFF;
             flow->client_seq_offset = (int32_t)(client_seq - flow->proxy_isn_client);
             flow->client_next_seq = client_seq + 1; // SYN consumes 1 byte
             flow->proxy_next_seq = flow->proxy_isn_client + 1;
             flow->state = TCP_STATE_SYN_SENT;
         }
     }
     // Handle SYN-ACK packet (server response)
     else if (tcp_header->Syn && tcp_header->Ack) {
         // This shouldn't happen in outbound, but handle it
         if (flow->state == TCP_STATE_SYN_SENT) {
             flow->server_isn = client_ack - 1; // Server's ISN is in the ACK
             flow->proxy_isn_server = (flow->server_isn * 2654435761UL) & 0xFFFFFFFF;
             flow->server_seq_offset = (int32_t)(flow->proxy_isn_server - flow->server_isn);
             flow->state = TCP_STATE_SYN_RECEIVED;
         }
     }
     // Handle ACK packet (connection established)
     else if (tcp_header->Ack && !tcp_header->Syn) {
         if (flow->state == TCP_STATE_SYN_RECEIVED) {
             flow->state = TCP_STATE_ESTABLISHED;
         }
     }
     // Handle FIN packet
     else if (tcp_header->Fin) {
         if (flow->state == TCP_STATE_ESTABLISHED) {
             flow->state = TCP_STATE_FIN_WAIT;
         }
     }
 
     // Adjust sequence number: client_seq -> proxy_seq
     if (flow->state != TCP_STATE_NONE) {
         uint32_t adjusted_seq = client_seq - (uint32_t)flow->client_seq_offset;
         tcp_header->SeqNum = htonl(adjusted_seq);
 
         // Adjust ACK number if present
         if (tcp_header->Ack && flow->state >= TCP_STATE_SYN_RECEIVED) {
             // ACK refers to server's sequence, need to adjust
             uint32_t adjusted_ack = client_ack - (uint32_t)flow->server_seq_offset;
             tcp_header->AckNum = htonl(adjusted_ack);
         }
 
         // Update expected sequence numbers
         uint32_t data_len = (uint32_t)payload_len;
         if (tcp_header->Syn || tcp_header->Fin) {
             data_len += 1; // SYN and FIN consume 1 byte
         }
         if (client_seq == flow->client_next_seq) {
             flow->client_next_seq += data_len;
             flow->proxy_next_seq += data_len;
         }
     }
 }
 
 // Adjust TCP sequence/ACK numbers for inbound packets (proxy->client)
 static void adjust_tcp_seq_ack_inbound(flow_t* flow, PWINDIVERT_TCPHDR tcp_header, UINT payload_len)
 {
     uint32_t proxy_seq = ntohl(tcp_header->SeqNum);
     uint32_t proxy_ack = ntohl(tcp_header->AckNum);
 
     // Handle SYN-ACK packet (server response)
     if (tcp_header->Syn && tcp_header->Ack) {
         if (flow->state == TCP_STATE_SYN_SENT) {
             // Server is responding with SYN-ACK
             flow->server_isn = proxy_seq;
             flow->proxy_isn_server = proxy_seq;
             flow->server_seq_offset = 0; // No offset initially
             flow->server_next_seq = proxy_seq + 1;
             flow->proxy_next_seq_in = proxy_seq + 1;
             flow->state = TCP_STATE_SYN_RECEIVED;
         }
     }
     // Handle ACK packet (connection established)
     else if (tcp_header->Ack && !tcp_header->Syn) {
         if (flow->state == TCP_STATE_SYN_RECEIVED) {
             flow->state = TCP_STATE_ESTABLISHED;
         }
     }
     // Handle FIN packet
     else if (tcp_header->Fin) {
         if (flow->state == TCP_STATE_ESTABLISHED) {
             flow->state = TCP_STATE_FIN_WAIT;
         }
     }
 
     // Adjust sequence number: proxy_seq -> server_seq (what client expects)
     if (flow->state != TCP_STATE_NONE) {
         uint32_t adjusted_seq = proxy_seq + (uint32_t)flow->server_seq_offset;
         tcp_header->SeqNum = htonl(adjusted_seq);
 
         // Adjust ACK number if present
         if (tcp_header->Ack && flow->state >= TCP_STATE_SYN_RECEIVED) {
             // ACK refers to client's sequence, need to adjust
             uint32_t adjusted_ack = proxy_ack + (uint32_t)flow->client_seq_offset;
             tcp_header->AckNum = htonl(adjusted_ack);
         }
 
         // Update expected sequence numbers
         uint32_t data_len = (uint32_t)payload_len;
         if (tcp_header->Syn || tcp_header->Fin) {
             data_len += 1; // SYN and FIN consume 1 byte
         }
         if (proxy_seq == flow->proxy_next_seq_in) {
             flow->proxy_next_seq_in += data_len;
             flow->server_next_seq += data_len;
         }
     }
 }
 
 // Find flow by client (dst of inbound packet)
 static flow_t* find_flow_by_client(uint32_t client_ip, uint16_t client_port)
 {
     uint64_t key = make_key(client_ip, client_port);
     flow_map_entry_t* entry;
 
     AcquireSRWLockShared(&flows_lock);
     entry = find_flow_entry(&flows_map, key);
     ReleaseSRWLockShared(&flows_lock);
 
     if (entry != NULL) {
         return &entry->flow;
     }
     return NULL;
 }
 
 // Add or update mapping for client -> original destination
 static flow_t* add_or_update_flow(uint32_t client_ip, uint16_t client_port, uint32_t orig_dst_ip, uint16_t orig_dst_port)
 {
     uint64_t key = make_key(client_ip, client_port);
     flow_map_entry_t* entry;
 
     AcquireSRWLockExclusive(&flows_lock);
     entry = add_or_update_flow_entry(&flows_map, key, orig_dst_ip, orig_dst_port);
     ReleaseSRWLockExclusive(&flows_lock);
 
     if (entry != NULL) {
         return &entry->flow;
     }
     return NULL;
 }
 
 static void cleanup_expired_flows(void)
 {
     AcquireSRWLockExclusive(&flows_lock);
     remove_expired_flows(&flows_map);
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
 
         // Only process TCP packets
         if (tcp_header == NULL || ip_proto != IPPROTO_TCP) {
             // Not a TCP packet, pass through
             WinDivertSend(handle, packet, packet_len, NULL, &addr);
             continue;
         }
 
         // save original dest
         uint32_t orig_dst = ip_header->DstAddr; // network order
         uint16_t orig_dst_port = ntohs(tcp_header->DstPort);
         uint32_t client_ip = ip_header->SrcAddr; // network order
         uint16_t client_port = ntohs(tcp_header->SrcPort);
 
         // store mapping keyed by client_ip/client_port
         flow_t* flow = add_or_update_flow(client_ip, client_port, orig_dst, orig_dst_port);
         if (flow == NULL) {
             printf("[ERROR] Failed to add/update flow for %u.%u.%u.%u:%u\n",
                 (unsigned)((ntohl(client_ip) >> 24) & 0xFF),
                 (unsigned)((ntohl(client_ip) >> 16) & 0xFF),
                 (unsigned)((ntohl(client_ip) >> 8) & 0xFF),
                 (unsigned)(ntohl(client_ip) & 0xFF),
                 (unsigned)client_port);
             WinDivertSend(handle, packet, packet_len, NULL, &addr);
             continue;
         }
 
         // Adjust TCP sequence/ACK numbers before rewriting destination
         adjust_tcp_seq_ack_outbound(flow, tcp_header, payload_len);
 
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
         if (ip_header == NULL) {
             WinDivertSend(handle, packet, packet_len, NULL, &addr);
             continue;
         }
 
         // Only process TCP packets
         if (tcp_header == NULL || ip_proto != IPPROTO_TCP) {
             // Not a TCP packet, pass through
             WinDivertSend(handle, packet, packet_len, NULL, &addr);
             continue;
         }
 
         // Packet is from proxy -> client
         uint32_t dst_client_ip = ip_header->DstAddr; // network order
         uint16_t dst_client_port = ntohs(tcp_header->DstPort);
 
         flow_t* flow = find_flow_by_client(dst_client_ip, dst_client_port);
         if (flow == NULL) {
             // no mapping; pass through
             printf("[WARN] No flow mapping found for %u.%u.%u.%u:%u\n",
                 (unsigned)((ntohl(dst_client_ip) >> 24) & 0xFF),
                 (unsigned)((ntohl(dst_client_ip) >> 16) & 0xFF),
                 (unsigned)((ntohl(dst_client_ip) >> 8) & 0xFF),
                 (unsigned)(ntohl(dst_client_ip) & 0xFF),
                 (unsigned)dst_client_port);
             WinDivertSend(handle, packet, packet_len, NULL, &addr);
             continue;
         }
 
 
         // Adjust TCP sequence/ACK numbers before rewriting source
         adjust_tcp_seq_ack_inbound(flow, tcp_header, payload_len);
 
         // rewrite source (proxy -> original server)
         ip_header->SrcAddr = flow->orig_dst_ip;
         tcp_header->SrcPort = htons(flow->orig_dst_port);
 
         flow->last_seen = time(NULL);
 
 
         uint32_t client_ip_host = ntohl(dst_client_ip);
         uint32_t orig_server_ip_host = ntohl(flow->orig_dst_ip); // flow stores orig_dst_ip in network order
         uint16_t orig_server_port = flow->orig_dst_port; // stored in host order
 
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
 
 
 // service control handler
 void WINAPI ServiceCtrlHandler(DWORD ctrl)
 {
     switch (ctrl) {
     case SERVICE_CONTROL_STOP:
     case SERVICE_CONTROL_SHUTDOWN:
         if (g_status.dwCurrentState != SERVICE_STOP_PENDING) {
             g_status.dwControlsAccepted = 0;
             g_status.dwCurrentState = SERVICE_STOP_PENDING;
             g_status.dwWin32ExitCode = 0;
             g_status.dwCheckPoint = 1;
             SetServiceStatus(g_statusHandle, &g_status);
 
             // signal stop
             if (g_stopEvent) SetEvent(g_stopEvent);
         }
         break;
     case SERVICE_CONTROL_INTERROGATE:
         SetServiceStatus(g_statusHandle, &g_status);
         break;
     default:
         break;
     }
 }
 
 // ServiceMain: opens WinDivert handles and starts threads
 void WINAPI ServiceMain(DWORD argc, LPSTR* argv)
 {
     HANDLE g_hOut = INVALID_HANDLE_VALUE, g_hIn = INVALID_HANDLE_VALUE, g_hLocal = INVALID_HANDLE_VALUE;
     HANDLE g_thOut = NULL, g_thIn = NULL, g_tLocal = NULL;
     char filter_out[512];
     char filter_in[128];
     DWORD tid;
     UINT retry = 0;
 
     g_statusHandle = RegisterServiceCtrlHandlerA("WinDivertMITMRedirectService", ServiceCtrlHandler);
     if (!g_statusHandle) return;
 
     // init status
     ZeroMemory(&g_status, sizeof(g_status));
     g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
     g_status.dwCurrentState = SERVICE_START_PENDING;
     g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
     SetServiceStatus(g_statusHandle, &g_status);
 
     g_stopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
     if (!g_stopEvent) {
         ReportServiceEvent(EVENTLOG_ERROR_TYPE, 0x2000, "Failed to create stop event");
         g_status.dwCurrentState = SERVICE_STOPPED;
         g_status.dwWin32ExitCode = ERROR_NOT_ENOUGH_MEMORY;
         SetServiceStatus(g_statusHandle, &g_status);
         return;
     }
 
     InitializeSRWLock(&flows_lock);
 
 #if BLOCK_IPV6
     sprintf(filter_out, "(outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s) or (outbound and ipv6 and (tcp or udp))", PROXY_IP_STR, "127.0.0.1");
 #else
     sprintf(filter_out, "outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s", PROXY_IP_STR, "127.0.0.1");
 #endif
     sprintf(filter_in, "inbound and ip and tcp and ip.SrcAddr == %s", PROXY_IP_STR);
 
     ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x3000, "Opening WinDivert handles");
 
     g_hOut = WinDivertOpen(filter_out, WINDIVERT_LAYER_NETWORK, 0, 0);
     if (g_hOut == INVALID_HANDLE_VALUE) {
         ReportServiceEvent(EVENTLOG_ERROR_TYPE, 0x3001, "WinDivertOpen(outbound) failed");
         g_status.dwCurrentState = SERVICE_STOPPED;
         g_status.dwWin32ExitCode = GetLastError();
         SetServiceStatus(g_statusHandle, &g_status);
         return;
     }
 
     g_hIn = WinDivertOpen(filter_in, WINDIVERT_LAYER_NETWORK, 0, 0);
     if (g_hIn == INVALID_HANDLE_VALUE) {
         ReportServiceEvent(EVENTLOG_ERROR_TYPE, 0x3002, "WinDivertOpen(inbound) failed");
         WinDivertClose(g_hOut);
         g_status.dwCurrentState = SERVICE_STOPPED;
         g_status.dwWin32ExitCode = GetLastError();
         SetServiceStatus(g_statusHandle, &g_status);
         return;
     }
 
     // start worker threads
     g_thOut = CreateThread(NULL, 0, outbound_thread, g_hOut, 0, &tid);
     g_thIn = CreateThread(NULL, 0, inbound_thread, g_hIn, 0, &tid);
 
     g_status.dwCurrentState = SERVICE_RUNNING;
     g_status.dwCheckPoint = 0;
     SetServiceStatus(g_statusHandle, &g_status);
 
     ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x3003, "Service running");
 
     // main loop: wait for stop event and cleanup periodically
     while (WaitForSingleObject(g_stopEvent, 5000) == WAIT_TIMEOUT) {
         cleanup_expired_flows();
     }
 
     // SERVICE STOP requested: cleanup
     ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x3004, "Service stop requested, shutting down...");
 
     // Close WinDivert handles - this will make WinDivertRecv return
     if (g_hOut != INVALID_HANDLE_VALUE) {
         WinDivertClose(g_hOut);
         g_hOut = INVALID_HANDLE_VALUE;
     }
     if (g_hIn != INVALID_HANDLE_VALUE) {
         WinDivertClose(g_hIn);
         g_hIn = INVALID_HANDLE_VALUE;
     }
 
     // wait for worker threads to exit
     if (g_thOut) {
         WaitForSingleObject(g_thOut, 5000);
         CloseHandle(g_thOut); g_thOut = NULL;
     }
     if (g_thIn) {
         WaitForSingleObject(g_thIn, 5000);
         CloseHandle(g_thIn); g_thIn = NULL;
     }
 
     CloseHandle(g_stopEvent); g_stopEvent = NULL;
 
     g_status.dwCurrentState = SERVICE_STOPPED;
     g_status.dwWin32ExitCode = 0;
     SetServiceStatus(g_statusHandle, &g_status);
 
     ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x3005, "Service stopped");
 }
 
 // If -console is passed, run the original main loop as console for debugging
 int run_console_mode(void)
 {
     HANDLE g_hOut = INVALID_HANDLE_VALUE, g_hIn = INVALID_HANDLE_VALUE, g_hLocal = INVALID_HANDLE_VALUE;
     HANDLE g_thOut = NULL, g_thIn = NULL, g_tLocal = NULL;
     char filter_out[512];
     char filter_in[128];
     DWORD tid;
 
     InitializeSRWLock(&flows_lock);
 
 #if BLOCK_IPV6
     sprintf(filter_out, "(outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s) or (outbound and ipv6 and (tcp or udp))", PROXY_IP_STR, "127.0.0.1");
 #else
     sprintf(filter_out, "outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s", PROXY_IP_STR, "127.0.0.1");
 #endif
     sprintf(filter_in, "inbound and ip and tcp and ip.SrcAddr == %s", PROXY_IP_STR);
 
     printf("Opening WinDivert handles...\n");
     printf("Outbound filter: %s\n", filter_out);
     printf("Inbound filter : %s\n", filter_in);
 
     g_hOut = WinDivertOpen(filter_out, WINDIVERT_LAYER_NETWORK, 0, 0);
     if (g_hOut == INVALID_HANDLE_VALUE) {
         fprintf(stderr, "WinDivertOpen(outbound) failed: %u\n", GetLastError());
         return 1;
     }
 
     g_hIn = WinDivertOpen(filter_in, WINDIVERT_LAYER_NETWORK, 0, 0);
     if (g_hIn == INVALID_HANDLE_VALUE) {
         fprintf(stderr, "WinDivertOpen(inbound) failed: %u\n", GetLastError());
         WinDivertClose(g_hOut);
         return 1;
     }
 
     g_thOut = CreateThread(NULL, 0, outbound_thread, g_hOut, 0, &tid);
     g_thIn = CreateThread(NULL, 0, inbound_thread, g_hIn, 0, &tid);
 
     printf("Redirector running in console mode. Press Ctrl-C to exit.\n");
 
     // simple wait loop
     while (1) {
         Sleep(5000);
         cleanup_expired_flows();
     }
 
     return 0;
 }
 
 
 
 int main(int argc, char** argv)
 {
     // If -console present, run console mode
     if (argc > 1 && strcmp(argv[1], "-console") == 0) {
         return run_console_mode();
     }
 
     // otherwise run as service
     SERVICE_TABLE_ENTRYA ServiceTable[] = {
         { (LPSTR)"WinDivertMITMRedirectService", (LPSERVICE_MAIN_FUNCTIONA)ServiceMain },
         { NULL, NULL }
     };
 
     if (!StartServiceCtrlDispatcherA(ServiceTable)) {
         // failed to connect to service manager - maybe launched as console without -console
         fprintf(stderr, "StartServiceCtrlDispatcher failed: %u\n", GetLastError());
         return 1;
     }
 
     return 0;
 }
 
 