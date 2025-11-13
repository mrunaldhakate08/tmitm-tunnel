/*
 * windivert_mitm_redirect.c
 *
 * Simple WinDivert-based TCP redirector that forwards outbound TCP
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
 */


 #define _CRT_SECURE_NO_WARNINGS
 #define _WINSOCKAPI_ 
 
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <ws2tcpip.h>
#include "windivert.h"
 
 #define PROXY_IP_STR "11.111.11.11"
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
    uint32_t flow_id;      // Unique flow identifier for tunnel
    uint32_t client_ip;    // network order
    uint16_t client_port;  // host order
    uint32_t orig_dst_ip;  // network order
    uint16_t orig_dst_port;// host order
    time_t last_seen;
    char device_id[256];   // Device ID for identifying packets in WinDivert stream (custom wrapping)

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

// Global TLS tunnel variables
static SSL* g_ssl_tunnel = NULL;
static SSL_CTX* g_ssl_ctx = NULL;
static SOCKET g_tunnel_sockfd = INVALID_SOCKET;
static volatile int g_tunnel_authenticated = 0;
static SRWLOCK g_tunnel_lock;
static char g_device_id[256] = "asdfg-1234-12345-123asd"; // Device ID for custom wrapping

// Message protocol constants
#define MSG_TYPE_HELLO 0x01
#define MSG_TYPE_ACK   0x02
#define MSG_TYPE_TCP_PACKET_OUTBOUND 0x03  // Client->Server TCP packet
#define MSG_TYPE_TCP_PACKET_INBOUND  0x04  // Server->Client TCP packet
#define MSG_TYPE_ERROR 0x05

// Flow ID generator (simple counter, thread-safe with lock)
static uint32_t g_next_flow_id = 1;
static SRWLOCK g_flow_id_lock;
 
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
            // Update device_id if it changed (shouldn't happen, but ensure consistency)
            if (strcmp(entry->flow.device_id, g_device_id) != 0) {
                strncpy(entry->flow.device_id, g_device_id, sizeof(entry->flow.device_id) - 1);
                entry->flow.device_id[sizeof(entry->flow.device_id) - 1] = '\0';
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
    
    // Set device_id for WinDivert stream identification (custom wrapping)
    strncpy(entry->flow.device_id, g_device_id, sizeof(entry->flow.device_id) - 1);
    entry->flow.device_id[sizeof(entry->flow.device_id) - 1] = '\0'; // Ensure null termination

    // Generate unique flow_id
    AcquireSRWLockExclusive(&g_flow_id_lock);
    entry->flow.flow_id = g_next_flow_id++;
    if (g_next_flow_id == 0) g_next_flow_id = 1; // Wrap around, skip 0
    ReleaseSRWLockExclusive(&g_flow_id_lock);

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

// TCP option kinds
#define TCP_OPT_END     0x00  // End of options list
#define TCP_OPT_NOP     0x01  // No operation
#define TCP_OPT_DEVICE_ID 0xFD  // Experimental option for device_id (custom wrapping)

// Add device_id as TCP option to SYN packet (for transparent proxy identification)
// Returns new packet length, or 0 on error
static UINT add_device_id_tcp_option(UINT8* packet, UINT packet_len, PWINDIVERT_IPHDR ip_header, PWINDIVERT_TCPHDR tcp_header, const char* device_id)
{
    // Only add to SYN packets (connection initiation)
    if (!tcp_header->Syn || tcp_header->Ack) {
        return packet_len; // Not a SYN packet, don't modify
    }

    size_t device_id_len = strlen(device_id);
    if (device_id_len == 0 || device_id_len > 200) {
        return packet_len; // Invalid device_id length
    }

    // Calculate current TCP header size
    UINT tcp_hdr_len = (tcp_header->HdrLength * 4); // HdrLength is in 4-byte units
    if (tcp_hdr_len < 20 || tcp_hdr_len > 60) {
        return packet_len; // Invalid TCP header length
    }

    // Calculate option space needed
    // Format: [1 byte: kind][1 byte: length][device_id string]
    UINT opt_len = 2 + (UINT)device_id_len;
    // Round up to 4-byte boundary (TCP options must be 4-byte aligned)
    UINT opt_len_aligned = ((opt_len + 3) / 4) * 4;
    
    // Check if we have space (max TCP header is 60 bytes, current is tcp_hdr_len)
    UINT new_tcp_hdr_len = tcp_hdr_len + opt_len_aligned;
    if (new_tcp_hdr_len > 60) {
        printf("[WARN] Cannot add device_id TCP option: header would exceed 60 bytes\n");
        return packet_len; // Not enough space
    }

    // Calculate packet offsets
    UINT ip_hdr_len = (ip_header->HdrLength * 4);
    UINT payload_offset = ip_hdr_len + tcp_hdr_len;
    UINT total_packet_len = packet_len;
    UINT new_packet_len = total_packet_len + opt_len_aligned;

    // Check if packet buffer is large enough
    if (new_packet_len > 65536) {
        printf("[WARN] Cannot add device_id TCP option: packet would exceed max size\n");
        return packet_len;
    }

    // Allocate new packet buffer
    UINT8* new_packet = (UINT8*)malloc(new_packet_len);
    if (new_packet == NULL) {
        printf("[ERROR] Failed to allocate memory for packet with device_id option\n");
        return packet_len;
    }

    // Copy IP header and TCP header (without options)
    memcpy(new_packet, packet, ip_hdr_len + 20); // 20 = minimum TCP header size

    // Find end of existing options (after 20-byte base TCP header)
    UINT8* tcp_options_start = new_packet + ip_hdr_len + 20;
    UINT existing_options_len = tcp_hdr_len - 20;
    
    // Copy existing options
    if (existing_options_len > 0) {
        memcpy(tcp_options_start, packet + ip_hdr_len + 20, existing_options_len);
    }

    // Add device_id option
    UINT8* opt_ptr = tcp_options_start + existing_options_len;
    opt_ptr[0] = TCP_OPT_DEVICE_ID;  // Option kind
    opt_ptr[1] = (UINT8)opt_len;     // Option length (including kind and length bytes)
    memcpy(opt_ptr + 2, device_id, device_id_len);
    
    // Pad to 4-byte boundary with NOP
    for (UINT i = 2 + (UINT)device_id_len; i < opt_len_aligned; i++) {
        opt_ptr[i] = TCP_OPT_NOP;
    }

    // Update TCP header length
    PWINDIVERT_TCPHDR new_tcp_header = (PWINDIVERT_TCPHDR)(new_packet + ip_hdr_len);
    new_tcp_header->HdrLength = (UINT8)(new_tcp_hdr_len / 4);

    // Copy payload (if any)
    if (total_packet_len > payload_offset) {
        memcpy(new_packet + ip_hdr_len + new_tcp_hdr_len, 
               packet + payload_offset, 
               total_packet_len - payload_offset);
    }

    // Update IP header total length
    PWINDIVERT_IPHDR new_ip_header = (PWINDIVERT_IPHDR)new_packet;
    new_ip_header->Length = htons((uint16_t)new_packet_len);

    // Copy new packet back to original buffer (if it fits)
    if (new_packet_len <= 65536) {
        memcpy(packet, new_packet, new_packet_len);
        free(new_packet);
        return new_packet_len;
    }

    free(new_packet);
    return packet_len;
}
 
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

// Send message through TLS tunnel
static int send_tunnel_message(SSL* ssl, uint8_t msg_type, const void* payload, uint16_t payload_len)
{
    uint16_t total_len = htons(1 + payload_len); // 1 byte for msg_type + payload
    uint8_t msg_type_byte = msg_type;
    
    // Send: [2 bytes: length][1 byte: msg_type][payload]
    if (SSL_write(ssl, &total_len, sizeof(total_len)) != sizeof(total_len)) {
        return -1;
    }
    if (SSL_write(ssl, &msg_type_byte, sizeof(msg_type_byte)) != sizeof(msg_type_byte)) {
        return -1;
    }
    if (payload_len > 0 && SSL_write(ssl, payload, payload_len) != payload_len) {
        return -1;
    }
    return 0;
}

// Receive message from TLS tunnel
static int recv_tunnel_message(SSL* ssl, uint8_t* msg_type, void* buffer, uint16_t* buffer_len)
{
    uint16_t total_len;
    if (SSL_read(ssl, &total_len, sizeof(total_len)) != sizeof(total_len)) {
        return -1;
    }
    total_len = ntohs(total_len);
    
    if (total_len < 1) {
        return -1;
    }
    
    if (SSL_read(ssl, msg_type, 1) != 1) {
        return -1;
    }
    
    uint16_t payload_len = total_len - 1;
    if (payload_len > *buffer_len) {
        return -1; // Buffer too small
    }
    
    if (payload_len > 0) {
        if (SSL_read(ssl, buffer, payload_len) != payload_len) {
            return -1;
        }
    }
    
    *buffer_len = payload_len;
    return 0;
}

// Find flow by flow_id (for matching responses from tunnel)
static flow_t* find_flow_by_id(uint32_t flow_id)
{
    size_t i;
    flow_map_entry_t* entry;
    
    AcquireSRWLockShared(&flows_lock);
    // Linear search through all flows (could be optimized with a separate map)
    for (i = 0; i < HASH_TABLE_SIZE; ++i) {
        entry = flows_map.buckets[i];
        while (entry != NULL) {
            if (entry->flow.flow_id == flow_id) {
                ReleaseSRWLockShared(&flows_lock);
                return &entry->flow;
            }
            entry = entry->next;
        }
    }
    ReleaseSRWLockShared(&flows_lock);
    return NULL;
}

// Helper function to write all data, handling partial writes
static int ssl_write_all(SSL* ssl, const void* buf, int len)
{
    const char* p = (const char*)buf;
    int total = 0;
    int written;
    
    while (total < len) {
        written = SSL_write(ssl, p + total, len - total);
        if (written <= 0) {
            int err = SSL_get_error(ssl, written);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                // Would block, retry
                Sleep(1);
                continue;
            }
            // Error occurred
            return -1;
        }
        total += written;
    }
    return total;
}

// Helper function to build and send complete message atomically
static int ssl_send_message(SSL* ssl, uint8_t msg_type, const void* payload, int payload_len)
{
    // Build complete message in one buffer to ensure atomic write
    // Format: [2 bytes: total_len][1 byte: msg_type][payload]
    uint16_t total_len = htons(1 + payload_len);
    uint8_t* buffer = (uint8_t*)malloc(2 + 1 + payload_len);
    if (buffer == NULL) {
        return -1;
    }
    
    // Copy message length (network order)
    memcpy(buffer, &total_len, 2);
    // Copy message type
    buffer[2] = msg_type;
    // Copy payload
    if (payload_len > 0 && payload != NULL) {
        memcpy(buffer + 3, payload, payload_len);
    }
    
    // Send entire message in one SSL_write call
    int total = ssl_write_all(ssl, buffer, 2 + 1 + payload_len);
    free(buffer);
    
    if (total != (2 + 1 + payload_len)) {
        return -1;
    }
    return 0;
}

// Encode and send TCP packet through TLS tunnel
// Packet format (v2 with device_id - custom wrapping):
// [1 byte: msg_type = 0x03]
// [4 bytes: flow_id]
// [4 bytes: orig_dst_ip (network order)]
// [2 bytes: orig_dst_port (network order)]
// [4 bytes: client_ip (network order)]
// [2 bytes: client_port (network order)]
// [4 bytes: packet_length]
// [2 bytes: device_id_length]
// [N bytes: device_id (UTF-8 string)]
// [packet_data]
static int send_tcp_packet_through_tunnel(flow_t* flow, const UINT8* packet, UINT packet_len)
{
    if (!g_ssl_tunnel || !g_tunnel_authenticated) {
        printf("[TUNNEL-OUT] Tunnel not ready (ssl=%p, auth=%d)\n", g_ssl_tunnel, g_tunnel_authenticated);
        return -1; // Tunnel not ready
    }

    uint8_t msg_type = MSG_TYPE_TCP_PACKET_OUTBOUND;
    uint32_t flow_id = htonl(flow->flow_id);
    uint32_t orig_dst_ip = flow->orig_dst_ip; // already network order
    uint16_t orig_dst_port = htons(flow->orig_dst_port); // convert to network order
    uint32_t client_ip = flow->client_ip; // already network order
    uint16_t client_port = htons(flow->client_port); // convert to network order
    uint32_t packet_length = htonl((uint32_t)packet_len);

    // Get device_id length (custom wrapping)
    uint16_t device_id_len = (uint16_t)strlen(g_device_id);
    if (device_id_len > 256) {
        printf("[TUNNEL-OUT] Device ID too long: %d bytes\n", device_id_len);
        return -1;
    }
    uint16_t device_id_len_net = htons(device_id_len);

    // Build complete payload: [4 bytes: flow_id][4 bytes: orig_dst_ip][2 bytes: orig_dst_port]
    //                         [4 bytes: client_ip][2 bytes: client_port][4 bytes: packet_length]
    //                         [2 bytes: device_id_length][N bytes: device_id][packet_data]
    int payload_len = 4 + 4 + 2 + 4 + 2 + 4 + 2 + device_id_len + packet_len;
    uint8_t* payload = (uint8_t*)malloc(payload_len);
    if (payload == NULL) {
        printf("[TUNNEL-OUT] Failed to allocate payload buffer\n");
        return -1;
    }
    
    int offset = 0;
    memcpy(payload + offset, &flow_id, 4); offset += 4;
    memcpy(payload + offset, &orig_dst_ip, 4); offset += 4;
    memcpy(payload + offset, &orig_dst_port, 2); offset += 2;
    memcpy(payload + offset, &client_ip, 4); offset += 4;
    memcpy(payload + offset, &client_port, 2); offset += 2;
    memcpy(payload + offset, &packet_length, 4); offset += 4;
    memcpy(payload + offset, &device_id_len_net, 2); offset += 2; // device_id length (custom wrapping)
    memcpy(payload + offset, g_device_id, device_id_len); offset += device_id_len; // device_id (custom wrapping)
    if (packet_len > 0) {
        memcpy(payload + offset, packet, packet_len);
    }
    
    AcquireSRWLockExclusive(&g_tunnel_lock);
    
    // Send complete message atomically
    int result = ssl_send_message(g_ssl_tunnel, msg_type, payload, payload_len);
    
    ReleaseSRWLockExclusive(&g_tunnel_lock);
    free(payload);
    
    if (result < 0) {
        int err = SSL_get_error(g_ssl_tunnel, 0);
        printf("[TUNNEL-OUT] SSL_send_message failed: SSL_error=%d\n", err);
        return -1;
    }
    
    return 0;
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

        // After authentication, redirect packets directly to transparent proxy (like main.c)
        if (g_tunnel_authenticated) {
            // Add device_id as TCP option to SYN packets (for transparent proxy identification)
            // This allows tserver:443 to identify which device the connection belongs to
            if (tcp_header->Syn && !tcp_header->Ack) {
                UINT new_packet_len = add_device_id_tcp_option(packet, packet_len, ip_header, tcp_header, flow->device_id);
                if (new_packet_len != packet_len) {
                    packet_len = new_packet_len;
                    // Re-parse packet after modification
                    if (!WinDivertHelperParsePacket(packet, packet_len, &ip_header, NULL, &ip_proto, NULL, NULL, &tcp_header, NULL, &payload, &payload_len, NULL, NULL)) {
                        printf("[ERROR] Failed to re-parse packet after adding device_id option\n");
                        WinDivertSend(handle, packet, packet_len, NULL, &addr);
                        continue;
                    }
                }
            }

            // Rewrite destination to proxy (transparent proxy on port 443)
            ip_header->DstAddr = parse_ip(PROXY_IP_STR);
            tcp_header->DstPort = htons((uint16_t)PROXY_PORT);

            // Recompute checksums (after all modifications)
            WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);
            
            uint32_t client_ip_host = ntohl(client_ip);
            uint32_t orig_dst_host = ntohl(orig_dst);
            printf("[OUT] [device_id:%s] %u.%u.%u.%u:%u -> %s:%u [SRC]:%u.%u.%u.%u:%u [flow_id:%u]\n",
                flow->device_id, // Device ID for WinDivert stream identification (custom wrapping)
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
                (unsigned)client_port,
                (unsigned)flow->flow_id);

            // Send (injected packet will go to kernel and onto proxy)
            if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
                // send failed; drop
            }
        } else {
            // Tunnel not authenticated yet, drop packet
            printf("[OUT] Tunnel not authenticated, dropping packet\n");
        }
     }
     return 0;
 }

// Thread: keep authentication connection alive (no longer processing packets through tunnel)
DWORD WINAPI tunnel_keepalive_thread(LPVOID arg)
{
    // Keep the TLS connection alive for authentication
    // If connection drops, authentication is lost and packets will be rejected
    // We don't actively read - just let the connection stay open
    
    printf("[TUNNEL-KEEPALIVE] Thread started, monitoring authentication connection...\n");
    
    // Just sleep and let the connection stay open
    // The connection will remain alive as long as it's not closed by the server
    // We'll detect closure when SSL operations fail
    while (g_tunnel_authenticated && g_ssl_tunnel) {
        Sleep(30000); // Check every 30 seconds
        
        // Try a very simple operation to check if connection is still alive
        // Use SSL_pending to check without reading
        int pending = SSL_pending(g_ssl_tunnel);
        if (pending < 0) {
            // Error checking - connection might be closed
            int err = SSL_get_error(g_ssl_tunnel, -1);
            if (err == SSL_ERROR_ZERO_RETURN || err == SSL_ERROR_SYSCALL) {
                printf("[TUNNEL-KEEPALIVE] Authentication connection closed (error: %d)\n", err);
                g_tunnel_authenticated = 0;
                break;
            }
        }
        // If pending >= 0, connection is still alive (even if pending is 0, that's OK)
    }
    
    printf("[TUNNEL-KEEPALIVE] Thread exiting\n");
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
            // Note: This is expected for tunnel mode - responses come through tunnel_response_thread
            // Only log if tunnel is not authenticated (fallback mode)
            if (!g_tunnel_authenticated) {
                printf("[WARN] No flow mapping found for %u.%u.%u.%u:%u\n",
                    (unsigned)((ntohl(dst_client_ip) >> 24) & 0xFF),
                    (unsigned)((ntohl(dst_client_ip) >> 16) & 0xFF),
                    (unsigned)((ntohl(dst_client_ip) >> 8) & 0xFF),
                    (unsigned)(ntohl(dst_client_ip) & 0xFF),
                    (unsigned)dst_client_port);
            }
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
         printf("[IN]  [device_id:%s] %s:%u -> %u.%u.%u.%u:%u   (rewriting src -> %u.%u.%u.%u:%u) [flow_id:%u]\n",
             flow->device_id, // Device ID for WinDivert stream identification (custom wrapping)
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
             (unsigned)orig_server_port,
             (unsigned)flow->flow_id);
 
 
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
    HANDLE thOut = NULL, thIn = NULL, thTunnelKeepalive = NULL, tLocal = NULL;
     uint32_t proxy_ip = parse_ip(PROXY_IP_STR);
 
     WINDIVERT_ADDRESS addr;
     WINDIVERT_DATA_SOCKET socket_data;
     UINT packet_len;
 
 
    // ===== TLS Tunnel Initialization =====
    printf("[TUNNEL] Initializing TLS tunnel...\n");
    
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
    
    const SSL_METHOD* method = TLS_client_method();
    g_ssl_ctx = SSL_CTX_new(method);
    if (!g_ssl_ctx) {
        fprintf(stderr, "[TUNNEL] Unable to create SSL context\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }
    
    // Initialize Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        fprintf(stderr, "[TUNNEL] WSAStartup failed\n");
        return 1;
    }
    
    // Create TCP socket to tunnel server
    g_tunnel_sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_tunnel_sockfd == INVALID_SOCKET) {
        fprintf(stderr, "[TUNNEL] socket failed: %d\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }
    
    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(442); // Tunnel server port
    if (inet_pton(AF_INET, "11.111.111.11", &serv_addr.sin_addr) <= 0) {
        fprintf(stderr, "[TUNNEL] Invalid address\n");
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    printf("[TUNNEL] Connecting to Tserver:442...\n");
    if (connect(g_tunnel_sockfd, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) == SOCKET_ERROR) {
        fprintf(stderr, "[TUNNEL] connect failed: %d\n", WSAGetLastError());
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    // Attach TLS to socket
    g_ssl_tunnel = SSL_new(g_ssl_ctx);
    SSL_set_fd(g_ssl_tunnel, (int)g_tunnel_sockfd);
    
    printf("[TUNNEL] Performing TLS handshake...\n");
    if (SSL_connect(g_ssl_tunnel) <= 0) {
        fprintf(stderr, "[TUNNEL] TLS handshake failed\n");
        ERR_print_errors_fp(stderr);
        SSL_free(g_ssl_tunnel);
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    printf("[TUNNEL] TLS tunnel established.\n");
    
    // Send HELLO message with device_id
    // Note: g_device_id is already set as default, but can be changed here if needed
    char hello_json[256];
    snprintf(hello_json, sizeof(hello_json), "{\"msg_type\":\"HELLO\",\"device_id\":\"%s\"}", g_device_id);
    
    printf("[TUNNEL] Sending HELLO with device_id: %s\n", g_device_id);
    if (send_tunnel_message(g_ssl_tunnel, MSG_TYPE_HELLO, hello_json, (uint16_t)strlen(hello_json)) < 0) {
        fprintf(stderr, "[TUNNEL] Failed to send HELLO\n");
        SSL_free(g_ssl_tunnel);
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    // Wait for ACK response
    uint8_t msg_type;
    char ack_buffer[512];
    uint16_t ack_len = sizeof(ack_buffer);
    
    printf("[TUNNEL] Waiting for ACK...\n");
    if (recv_tunnel_message(g_ssl_tunnel, &msg_type, ack_buffer, &ack_len) < 0) {
        fprintf(stderr, "[TUNNEL] Failed to receive ACK\n");
        SSL_free(g_ssl_tunnel);
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    if (msg_type != MSG_TYPE_ACK) {
        fprintf(stderr, "[TUNNEL] Expected ACK, got message type: 0x%02x\n", msg_type);
        SSL_free(g_ssl_tunnel);
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    ack_buffer[ack_len] = '\0';
    printf("[TUNNEL] Received ACK: %s\n", ack_buffer);
    
    // Check if authentication succeeded
    if (strstr(ack_buffer, "\"status\":\"authenticated\"") != NULL) {
        g_tunnel_authenticated = 1;
        printf("[TUNNEL] Device authenticated successfully!\n");
    } else {
        fprintf(stderr, "[TUNNEL] Authentication failed\n");
        SSL_free(g_ssl_tunnel);
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    InitializeSRWLock(&g_tunnel_lock);
    InitializeSRWLock(&g_flow_id_lock);
    // ===== TLS Tunnel Initialization Complete =====
 
 
 
 
 
 
 
 
 
 
     InitializeSRWLock(&flows_lock);
     init_flow_map(&flows_map);
 
     // Build filters: outbound TCP except packets already to proxy IP, and inbound TCP from proxy IP
     // Also capture IPv6 packets if blocking is enabled
 #if BLOCK_IPV6
          // Capture IPv6 TCP and UDP packets to block them (but allow IPv6 DNS to work)
     sprintf(filter_out, "(outbound and ip and tcp and not ip.DstAddr == %s and not ip.SrcAddr == %s) or (outbound and ipv6 and (tcp or udp))", PROXY_IP_STR, "127.0.0.1");
     //sprintf(filter_out, "(outbound and ip and tcp and not ip.DstAddr == %s and tcp.SrcPort!= %s) or (outbound and ipv6 and (tcp or udp))", PROXY_IP_STR, "8080");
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
    
    // Start tunnel keepalive thread (monitors authentication connection)
    thTunnelKeepalive = CreateThread(NULL, 0, tunnel_keepalive_thread, NULL, 0, &tid);
    if (thTunnelKeepalive == NULL) {
        fprintf(stderr, "Failed to create tunnel keepalive thread\n");
        WinDivertClose(hOut);
        WinDivertClose(hIn);
        return 1;
    }
 
 
     printf("Redirector running. Press Ctrl-C to exit.\n");
 
     // main loop: cleanup expired flows periodically
     while (1) {
         Sleep(5000);
         cleanup_expired_flows();
     }
 
    // never reached in this simple example
    CloseHandle(thOut);
    CloseHandle(thIn);
    if (thTunnelKeepalive) CloseHandle(thTunnelKeepalive);
    //CloseHandle(tLocal);

    WinDivertClose(hOut);
    WinDivertClose(hIn);
    //WinDivertClose(hLocal);

    // Cleanup TLS tunnel
    if (g_ssl_tunnel) {
        SSL_shutdown(g_ssl_tunnel);
        SSL_free(g_ssl_tunnel);
    }
    if (g_tunnel_sockfd != INVALID_SOCKET) {
        closesocket(g_tunnel_sockfd);
    }
    if (g_ssl_ctx) {
        SSL_CTX_free(g_ssl_ctx);
    }
    EVP_cleanup();
    WSACleanup();

    return 0;
 }
 
 
 
 
 
 
 