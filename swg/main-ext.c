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

 #define PROXY_IP_STR "54.164.94.236"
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

// Global injection handle for SYN-ACK injection (set in main)
HANDLE g_hInj = INVALID_HANDLE_VALUE;
 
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

// Note: TCP option injection removed - using tunnel metadata approach instead
// All packets are sent through TLS tunnel with device_id in metadata
 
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
    // For non-blocking sockets, SSL_write may need multiple calls
    int n;
    
    // Send length (2 bytes)
    int written = 0;
    while (written < sizeof(total_len)) {
        n = SSL_write(ssl, ((uint8_t*)&total_len) + written, sizeof(total_len) - written);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                // Wait for socket to be ready
                Sleep(10);
                continue;
            }
            return -1; // Real error
        }
        written += n;
    }
    
    // Send msg_type (1 byte)
    written = 0;
    while (written < sizeof(msg_type_byte)) {
        n = SSL_write(ssl, ((uint8_t*)&msg_type_byte) + written, sizeof(msg_type_byte) - written);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                Sleep(10);
                continue;
            }
            return -1;
        }
        written += n;
    }
    
    // Send payload
    if (payload_len > 0) {
        written = 0;
        while (written < payload_len) {
            n = SSL_write(ssl, ((uint8_t*)payload) + written, payload_len - written);
            if (n <= 0) {
                int err = SSL_get_error(ssl, n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    Sleep(10);
                    continue;
                }
                return -1;
            }
            written += n;
        }
    }
    
    return 0;
}

// Receive message from TLS tunnel
// Returns: 0 on success, -1 on error, -2 on would block (no data available)
static int recv_tunnel_message(SSL* ssl, uint8_t* msg_type, void* buffer, uint16_t* buffer_len)
{
    // Read message length (2 bytes, network byte order)
    // For non-blocking sockets, SSL_read will return immediately if no data
    uint16_t total_len;
    int n;
    int total_read = 0;
    
    // Read length field (2 bytes) - may need multiple reads for non-blocking
    // Always try to read - SSL_read will handle buffering and return SSL_ERROR_WANT_READ if no data
    while (total_read < sizeof(total_len)) {
        // Try to read from SSL - it will handle buffering internally
        n = SSL_read(ssl, ((uint8_t*)&total_len) + total_read, sizeof(total_len) - total_read);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                // Would block - no data available yet
                return -2;
            }
            // Real error or connection closed
            if (err == SSL_ERROR_ZERO_RETURN) {
                printf("[TUNNEL-RESP-DEBUG] Connection closed (SSL_ERROR_ZERO_RETURN)\n");
            } else {
                printf("[TUNNEL-RESP-DEBUG] SSL_read error: %d\n", err);
            }
            return -1;
        }
        total_read += n;
    }
    // Convert from network byte order to host byte order
    total_len = ntohs(total_len);
    
    // Debug: log the raw bytes we read (for debugging misalignment)
    // Note: We can't easily get the raw bytes after ntohs, but we can log the value
    printf("[TUNNEL-RESP-DEBUG] Read total_len: %u (0x%04x)\n", total_len, total_len);
    
    // Validate total length
    // Note: total_len includes msg_type (1 byte), so minimum is 1
    // Maximum should be reasonable (e.g., 65535, but in practice much smaller)
    if (total_len < 1) {
        printf("[TUNNEL-RESP] Invalid total_len (too small): %u\n", total_len);
        return -1;
    }
    if (total_len > 65535) {
        printf("[TUNNEL-RESP] Invalid total_len (too large): %u\n", total_len);
        return -1;
    }
    // Sanity check: if total_len is suspiciously large, might be reading wrong bytes
    if (total_len > 10000) {
        printf("[TUNNEL-RESP] Warning: total_len seems too large: %u (possible misalignment)\n", total_len);
        // Don't return error, but log it
    }
    
    // Read message type (1 byte) - may need multiple reads for non-blocking
    total_read = 0;
    while (total_read < 1) {
        n = SSL_read(ssl, ((uint8_t*)msg_type) + total_read, 1 - total_read);
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                return -2; // Would block
            }
            return -1; // Error
        }
        total_read += n;
    }
    
    // Debug: log message type immediately after reading
    printf("[TUNNEL-RESP-DEBUG] Read msg_type: 0x%02x (total_len=%u)\n", *msg_type, total_len);
    
    // Calculate payload length (total_len includes msg_type, so payload = total_len - 1)
    uint16_t payload_len = total_len - 1;
    
    // Store original buffer size for error reporting
    uint16_t original_buffer_size = *buffer_len;
    
    if (payload_len > *buffer_len) {
        printf("[TUNNEL-RESP] Payload too large: %u (buffer: %u, original: %u)\n", payload_len, *buffer_len, original_buffer_size);
        // Buffer too small - this is a serious error
        // We can't skip the payload, so we need to read it anyway to maintain stream alignment
        // Read into a temporary buffer if needed, or just read and discard
        if (payload_len > 65536) {
            printf("[TUNNEL-RESP] Payload size %u exceeds maximum, aborting\n", payload_len);
            return -1;
        }
        // Read the payload into a temporary buffer to maintain stream alignment
        // This is critical - we MUST read the payload even if we can't store it,
        // otherwise the stream will be misaligned for all subsequent messages
        uint8_t* temp_buffer = (uint8_t*)malloc(payload_len);
        if (temp_buffer == NULL) {
            printf("[TUNNEL-RESP] Failed to allocate temp buffer for large payload %u\n", payload_len);
            // Can't read payload - stream will be misaligned, but we have no choice
            return -1;
        }
        n = SSL_read(ssl, temp_buffer, payload_len);
        free(temp_buffer);
        if (n != payload_len) {
            printf("[TUNNEL-RESP] Failed to read large payload: %d/%u (stream may be misaligned)\n", n, payload_len);
            return -1;
        }
        printf("[TUNNEL-RESP] Read and discarded large payload: %u bytes (stream aligned)\n", payload_len);
        // Set buffer_len to 0 to indicate we couldn't store it
        *buffer_len = 0;
        return -1; // Return error but stream is aligned
    }
    
    // Read payload - SSL_read can return partial reads, so we need to loop until all bytes are read
    // This is critical: if we don't read all bytes, the stream will be misaligned
    if (payload_len > 0) {
        uint8_t* buf_ptr = (uint8_t*)buffer;
        uint16_t remaining = payload_len;
        int total_read = 0;
        
        while (remaining > 0) {
            n = SSL_read(ssl, buf_ptr + total_read, remaining);
            if (n <= 0) {
                int err = SSL_get_error(ssl, n);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    // Would block - we've read some data but not all
                    // This is a problem because we can't resume reading from the middle
                    // For now, return -2 and let the caller retry (but this will cause issues)
                    // TODO: We need to maintain state to resume partial reads
                    printf("[TUNNEL-RESP] SSL_read would block after reading %d/%u bytes (stream may be misaligned)\n", total_read, payload_len);
                    return -2; // Would block - caller should retry
                }
                printf("[TUNNEL-RESP] SSL_read error while reading payload: %d, err=%d (read %d/%u)\n", n, err, total_read, payload_len);
                return -1; // Error
            }
            total_read += n;
            remaining -= n;
            
            // Debug: log progress for large payloads
            if (payload_len > 1000 && total_read % 1000 == 0) {
                printf("[TUNNEL-RESP] Reading payload: %d/%u bytes\n", total_read, payload_len);
            }
        }
        
        // Verify we read all bytes
        if (total_read != payload_len) {
            printf("[TUNNEL-RESP] FATAL: Incomplete payload read: %d/%u (this shouldn't happen with loop)\n", total_read, payload_len);
            return -1; // Incomplete read (shouldn't happen with the loop above)
        }
        
        // Debug: log successful read
        if (payload_len > 100) {
            printf("[TUNNEL-RESP] Successfully read complete payload: %u bytes\n", payload_len);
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
    printf("[FLOW-1-CLIENT] Sending packet through tunnel: flow_id=%u, device_id='%s', packet_len=%u\n",
        flow->flow_id, g_device_id, packet_len);
    int result = ssl_send_message(g_ssl_tunnel, msg_type, payload, payload_len);
    
    ReleaseSRWLockExclusive(&g_tunnel_lock);
    free(payload);
    
    if (result < 0) {
        int err = SSL_get_error(g_ssl_tunnel, 0);
        printf("[FLOW-1-CLIENT] ERROR: SSL_send_message failed: SSL_error=%d\n", err);
        return -1;
    }
    
    printf("[FLOW-1-CLIENT] Successfully sent packet through tunnel\n");
    return 0;
}

// Function to inject a SYN-ACK packet immediately after receiving SYN
// This makes the client's TCP stack think the connection is established
static void inject_syn_ack(flow_t* flow, uint8_t* original_packet, UINT packet_len, PWINDIVERT_IPHDR ip_header, PWINDIVERT_TCPHDR tcp_header, PWINDIVERT_ADDRESS* original_addr)
{
    if (g_hInj == INVALID_HANDLE_VALUE) {
        printf("[TUNNEL-OUT] Cannot inject SYN-ACK: injection handle not available\n");
        return;
    }
    
    // Create a clean minimal SYN-ACK packet from scratch (40 bytes: 20 IP + 20 TCP)
    // This is more reliable than modifying the original packet
    uint8_t syn_ack_packet[40];
    memset(syn_ack_packet, 0, sizeof(syn_ack_packet));
    
    // Build IP header (20 bytes)
    syn_ack_packet[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    syn_ack_packet[1] = 0x00; // TOS
    *((uint16_t*)(syn_ack_packet + 2)) = htons(40); // Total length: 40 bytes
    *((uint16_t*)(syn_ack_packet + 4)) = htons(0); // Identification (can be 0)
    syn_ack_packet[6] = 0x40; // Flags: Don't Fragment
    syn_ack_packet[7] = 0x00; // Fragment offset
    syn_ack_packet[8] = 64; // TTL
    syn_ack_packet[9] = IPPROTO_TCP; // Protocol: TCP
    *((uint16_t*)(syn_ack_packet + 10)) = 0; // Checksum (will be calculated)
    
    // Swap source/destination IP from original packet
    *((uint32_t*)(syn_ack_packet + 12)) = ip_header->DstAddr; // Server IP (original destination)
    *((uint32_t*)(syn_ack_packet + 16)) = ip_header->SrcAddr; // Client IP
    
    // Build TCP header (20 bytes)
    *((uint16_t*)(syn_ack_packet + 20)) = tcp_header->DstPort; // Server port
    *((uint16_t*)(syn_ack_packet + 22)) = tcp_header->SrcPort; // Client port
    
    // Set sequence number (server's ISN)
    uint32_t server_isn = (flow->client_isn * 2654435761UL) & 0xFFFFFFFF;
    *((uint32_t*)(syn_ack_packet + 24)) = htonl(server_isn);
    
    // Set ACK number (client's ISN + 1, since SYN consumes 1 byte)
    *((uint32_t*)(syn_ack_packet + 28)) = htonl(flow->client_isn + 1);
    
    syn_ack_packet[32] = 0x50; // Data offset: 5 (20 bytes), reserved: 0
    syn_ack_packet[33] = 0x12; // Flags: SYN (0x02) + ACK (0x10) = 0x12
    *((uint16_t*)(syn_ack_packet + 34)) = htons(65535); // Window size
    *((uint16_t*)(syn_ack_packet + 36)) = 0; // Checksum (will be calculated)
    *((uint16_t*)(syn_ack_packet + 38)) = 0; // Urgent pointer
    
    UINT syn_ack_len = 40; // Total: 40 bytes
    
    // Initialize WINDIVERT_ADDRESS for injection
    // For inbound packets, we need to set the interface index
    WINDIVERT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.Layer = 0; // WINDIVERT_LAYER_NETWORK
    addr.Event = 0; // WINDIVERT_NETWORK_EVENT
    // For inbound injection, try interface 1 (loopback) first
    // WinDivert requires a valid interface index for inbound injection
    addr.Network.IfIdx = 1; // Try loopback interface
    addr.Network.SubIfIdx = 0;
    
    // Debug: log interface index being used
    printf("[TUNNEL-OUT] Using interface index %u for SYN-ACK injection\n", addr.Network.IfIdx);
    
    // Calculate checksums (IP and TCP)
    WinDivertHelperCalcChecksums(syn_ack_packet, syn_ack_len, &addr, 0);
    
    // Verify packet is valid before injection
    PWINDIVERT_IPHDR verify_ip;
    PWINDIVERT_TCPHDR verify_tcp;
    PWINDIVERT_IPV6HDR ip6_header;
    UINT8 ip_proto;
    PVOID payload;
    UINT payload_len;
    
    if (!WinDivertHelperParsePacket(syn_ack_packet, syn_ack_len, &verify_ip, &ip6_header, &ip_proto, 
                                    NULL, NULL, &verify_tcp, NULL, &payload, &payload_len, NULL, NULL)) {
        printf("[TUNNEL-OUT] ERROR: Failed to parse SYN-ACK packet after creation (len=%u)\n", syn_ack_len);
        return;
    }
    
    // Validate it's IPv4 TCP
    if (verify_ip == NULL || ip_proto != IPPROTO_TCP || verify_tcp == NULL) {
        printf("[TUNNEL-OUT] ERROR: SYN-ACK packet is not valid IPv4 TCP\n");
        return;
    }
    
    // Debug: print packet details
    uint32_t src_ip = ntohl(verify_ip->SrcAddr);
    uint32_t dst_ip = ntohl(verify_ip->DstAddr);
    uint16_t src_port = ntohs(verify_tcp->SrcPort);
    uint16_t dst_port = ntohs(verify_tcp->DstPort);
    uint16_t ip_total_len = ntohs(verify_ip->Length);
    printf("[TUNNEL-OUT] Attempting to inject SYN-ACK: %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u (len=%u, IP_TotalLen=%u)\n",
        (unsigned)((src_ip >> 24) & 0xFF), (unsigned)((src_ip >> 16) & 0xFF), 
        (unsigned)((src_ip >> 8) & 0xFF), (unsigned)(src_ip & 0xFF), (unsigned)src_port,
        (unsigned)((dst_ip >> 24) & 0xFF), (unsigned)((dst_ip >> 16) & 0xFF), 
        (unsigned)((dst_ip >> 8) & 0xFF), (unsigned)(dst_ip & 0xFF), (unsigned)dst_port,
        (unsigned)syn_ack_len, (unsigned)ip_total_len);
    
    // Inject the SYN-ACK packet
    // Try multiple interface indices if the first one fails
    BOOL injected = FALSE;
    for (UINT32 if_idx = 1; if_idx <= 10 && !injected; if_idx++) {
        addr.Network.IfIdx = if_idx;
        addr.Network.SubIfIdx = 0;
        
        // Recalculate checksums for each attempt (in case interface index affects it)
        WinDivertHelperCalcChecksums(syn_ack_packet, syn_ack_len, &addr, 0);
        
        printf("[FLOW-1-CLIENT] Attempting to inject SYN-ACK (len=%u, IfIdx=%u)...\n", syn_ack_len, if_idx);
        if (WinDivertSend(g_hInj, syn_ack_packet, syn_ack_len, &addr, NULL)) {
            printf("[FLOW-1-CLIENT] SUCCESS: Injected SYN-ACK for flow %u (server_isn=%u, ack=%u, IfIdx=%u)\n", 
                flow->flow_id, server_isn, flow->client_isn + 1, if_idx);
            printf("[FLOW-1-CLIENT] Client TCP stack should now think connection is established\n");
            // Update flow state
            flow->server_isn = server_isn;
            flow->proxy_isn_server = server_isn; // For now, use same ISN
            flow->server_seq_offset = 0;
            flow->state = TCP_STATE_SYN_RECEIVED;
            injected = TRUE;
        } else {
            DWORD error = GetLastError();
            if (if_idx == 1) {
                // Only log error for first attempt to avoid spam
                printf("[FLOW-1-CLIENT] Failed with IfIdx=%u: %u (0x%x), trying next interface...\n", 
                    if_idx, error, error);
            }
        }
    }
    
    if (!injected) {
        DWORD error = GetLastError();
        printf("[FLOW-1-CLIENT] ERROR: Failed to inject SYN-ACK after trying multiple interfaces: %u (0x%x)\n", 
            error, error);
        printf("[FLOW-1-CLIENT] Packet details: len=%u, IP_TotalLen=%u\n", 
            syn_ack_len, ntohs(verify_ip->Length));
        printf("[FLOW-1-CLIENT] This will cause connection establishment to fail!\n");
    }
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

        // After authentication, send all packets through TLS tunnel with metadata
        // Then redirect the packet to the proxy server so the client's TCP stack
        // can establish a connection normally (proxy will send SYN-ACK)
        if (g_tunnel_authenticated) {
            // Send packet through TLS tunnel with metadata:
            // - device_id (from flow->device_id)
            // - flow_id
            // - original destination (orig_dst, orig_dst_port)
            // - client info (client_ip, client_port)
            // - raw packet data
            if (send_tcp_packet_through_tunnel(flow, packet, packet_len) == 0) {
                uint32_t client_ip_host = ntohl(client_ip);
                uint32_t orig_dst_host = ntohl(orig_dst);
                BOOL is_syn = (tcp_header->Syn && !tcp_header->Ack);
                printf("[TUNNEL-OUT] Flow %u: %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u [device_id:%s] [packet_len:%u]%s\n",
                    (unsigned)flow->flow_id,
                    (unsigned)((client_ip_host >> 24) & 0xFF),
                    (unsigned)((client_ip_host >> 16) & 0xFF),
                    (unsigned)((client_ip_host >> 8) & 0xFF),
                    (unsigned)(client_ip_host & 0xFF),
                    (unsigned)client_port,
                    (unsigned)((orig_dst_host >> 24) & 0xFF),
                    (unsigned)((orig_dst_host >> 16) & 0xFF),
                    (unsigned)((orig_dst_host >> 8) & 0xFF),
                    (unsigned)(orig_dst_host & 0xFF),
                    (unsigned)orig_dst_port,
                    flow->device_id,
                    (unsigned)packet_len,
                    is_syn ? " [SYN]" : "");
                
                // Drop the original packet - we've sent it through the tunnel
                // The server will generate SYN-ACK and send it back through the tunnel
                // The tunnel_response_thread will receive SYN-ACK and inject it
                // This allows the client's TCP stack to see SYN-ACK and complete the handshake
                printf("[TUNNEL-OUT] Dropping original packet (sent through tunnel, waiting for SYN-ACK from tunnel)\n");
                continue;
            } else {
                // Failed to send through tunnel - log and drop packet
                printf("[TUNNEL-OUT] Failed to send packet through tunnel, dropping\n");
                continue;
            }
        } else {
            // Tunnel not authenticated yet, drop packet
            printf("[OUT] Tunnel not authenticated, dropping packet\n");
            continue;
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

// Thread: receive response packets from tunnel and inject them into network
// Server sends: [2 bytes: total_len][1 byte: msg_type=0x04][4 bytes: flow_id][4 bytes: packet_length][packet_data]
DWORD WINAPI tunnel_response_thread(LPVOID arg)
{
    HANDLE hIn = (HANDLE)arg; // Inbound WinDivert handle for injecting response packets
    // Note: hIn has a filter that only accepts packets from proxy IP
    // For injection, we need a handle without filter restrictions
    // We'll use hIn but WinDivertSend should work regardless of filter
    uint8_t buffer[65536];
    uint8_t msg_type;
    uint16_t buffer_len;
    
    printf("[TUNNEL-RESP] Thread started, waiting for responses...\n");
    
    // Check if there's any pending data in SSL buffer (should be empty after ACK)
    int pending = SSL_pending(g_ssl_tunnel);
    if (pending > 0) {
        printf("[TUNNEL-RESP] Warning: %d bytes pending in SSL buffer at thread start\n", pending);
        // This shouldn't happen - ACK should have consumed all data
        // But we'll continue anyway
    }
    
    int loop_count = 0;
    while (g_tunnel_authenticated && g_ssl_tunnel) {
        // Periodic logging to confirm thread is alive (every 100 iterations = ~1 second)
        loop_count++;
        if (loop_count % 100 == 0) {
            printf("[TUNNEL-RESP] Thread alive, loop=%d, authenticated=%d, ssl_tunnel=%p\n", 
                loop_count, g_tunnel_authenticated, g_ssl_tunnel);
        }
        
        // Check if data is available before attempting read
        int pending = SSL_pending(g_ssl_tunnel);
        if (pending > 0) {
            printf("[TUNNEL-RESP] *** DATA AVAILABLE: %d bytes pending ***\n", pending);
        }
        
        // Use select() to wait for socket to be ready for reading
        // This ensures we don't call SSL_read() when there's no data available
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(g_tunnel_sockfd, &read_fds);
        struct timeval timeout;
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000; // 100ms timeout
        int select_result = select(0, &read_fds, NULL, NULL, &timeout);
        
        if (select_result > 0 && FD_ISSET(g_tunnel_sockfd, &read_fds)) {
            // Socket is ready for reading
            // Read message from tunnel
            // IMPORTANT: Always reset buffer_len to the actual buffer size before reading
            // Note: sizeof(buffer) is 65536, but uint16_t max is 65535, so cap it to prevent overflow
            // uint16_t overflow: 65536 % 65536 = 0, so we need to cap at 65535
            buffer_len = 65535; // Cap at uint16_t max (buffer is 65536, but uint16_t can only hold 65535)
            
            printf("[TUNNEL-RESP-DEBUG] Socket ready, calling recv_tunnel_message (loop=%d)\n", loop_count);
            int recv_result = recv_tunnel_message(g_ssl_tunnel, &msg_type, buffer, &buffer_len);
            printf("[TUNNEL-RESP-DEBUG] recv_tunnel_message returned: %d\n", recv_result);
            
            if (recv_result == -2) {
                // Would block - no data available yet, wait and retry
                if (loop_count % 100 == 0) {
                    printf("[TUNNEL-RESP] Would block (no data), waiting...\n");
                }
                Sleep(10);
                continue;
            } else if (recv_result < 0) {
                // Real error - check if connection is actually closed
                // Use SSL_peek to check without consuming data
                char peek_buf[1];
                int peek_result = SSL_peek(g_ssl_tunnel, peek_buf, 1);
                
                if (peek_result > 0) {
                    // Data is available, retry reading
                    Sleep(10);
                    continue;
                } else if (peek_result == 0) {
                    // Connection closed gracefully (EOF)
                    printf("[TUNNEL-RESP] Tunnel connection closed gracefully\n");
                    g_tunnel_authenticated = 0;
                    break;
                } else {
                    // Check the error
                    int err = SSL_get_error(g_ssl_tunnel, peek_result);
                    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                        // Would block, retry
                        Sleep(10);
                        continue;
                    } else if (err == SSL_ERROR_ZERO_RETURN) {
                        // Connection closed gracefully
                        printf("[TUNNEL-RESP] Tunnel connection closed (SSL_ERROR_ZERO_RETURN)\n");
                        g_tunnel_authenticated = 0;
                        break;
                    } else if (err == SSL_ERROR_SYSCALL) {
                        // Check if it's a real error or just no data
                        int sys_err = WSAGetLastError();
                        if (sys_err == WSAEWOULDBLOCK || sys_err == 0) {
                            // No data available, not a real error - retry
                            Sleep(10);
                            continue;
                        } else {
                            // Real error
                            printf("[TUNNEL-RESP] Tunnel connection error: SSL_error=%d, sys_err=%d\n", err, sys_err);
                            g_tunnel_authenticated = 0;
                            break;
                        }
                    } else {
                        // Other error - log but don't close connection, retry
                        printf("[TUNNEL-RESP] SSL error (retrying): %d\n", err);
                        Sleep(100);
                        continue;
                    }
                }
            }
        } else {
            // Socket not ready - no data available
            if (loop_count % 100 == 0) {
                printf("[TUNNEL-RESP] Socket not ready (select timeout), waiting...\n");
            }
            Sleep(10);
            continue;
        }
        
        // Debug: log received message type
        printf("[TUNNEL-RESP] Received message: type=0x%02x, payload_len=%u\n", msg_type, buffer_len);
        
        // Validate message type - if it's invalid, we might be misaligned
        // Known valid message types: 0x01 (HELLO), 0x02 (ACK), 0x03 (TCP_PACKET_OUTBOUND), 
        // 0x04 (TCP_PACKET_INBOUND), 0x05 (ERROR)
        if (msg_type == 0x00 || (msg_type > 0x05 && msg_type != 0x38)) {
            // 0x38 might be part of a length field (0x0138 = 312)
            // This suggests we're reading from the wrong position
            printf("[TUNNEL-RESP] Suspicious message type: 0x%02x, payload_len=%u (possible stream misalignment)\n", msg_type, buffer_len);
            
            // If payload_len is very large or suspicious, we might be misaligned
            // Try to recover by skipping this message
            // Note: We can't easily skip bytes in SSL stream, so we'll just continue
            // and hope the next read aligns correctly
            // In practice, if we're misaligned, we might need to close and reconnect
            // But for now, just log and continue
            continue;
        }
        
        // Check message type
        if (msg_type == MSG_TYPE_TCP_PACKET_INBOUND) {
            printf("[FLOW-9-CLIENT] === RECEIVED RESPONSE FROM TUNNEL ===\n");
            // Parse response packet: [4 bytes: flow_id][4 bytes: packet_length][packet_data]
            if (buffer_len < 8) {
                printf("[FLOW-9-CLIENT] ERROR: Response packet too short: %d bytes\n", buffer_len);
                continue;
            }
            
            // Extract flow_id and packet_length
            uint32_t flow_id = ntohl(*(uint32_t*)(buffer));
            uint32_t packet_length = ntohl(*(uint32_t*)(buffer + 4));
            printf("[FLOW-9-CLIENT] Flow ID: %u\n", flow_id);
            printf("[FLOW-9-CLIENT] Packet length: %u bytes\n", packet_length);
            
            if (packet_length > (buffer_len - 8) || packet_length > 65536) {
                printf("[TUNNEL-RESP] Invalid packet length: %u (buffer_len: %u)\n", packet_length, buffer_len);
                continue;
            }
            
            // Get packet data (IP packet)
            uint8_t* ip_packet = buffer + 8;
            UINT ip_packet_len = (UINT)packet_length;
            
            // Validate packet length
            if (ip_packet_len < 20) { // Minimum IP header size
                printf("[TUNNEL-RESP] Packet too short: %u bytes (minimum 20 for IP header)\n", ip_packet_len);
                continue;
            }
            if (ip_packet_len > (buffer_len - 8)) {
                printf("[TUNNEL-RESP] Packet length mismatch: packet_length=%u, available=%u\n", ip_packet_len, buffer_len - 8);
                continue;
            }
            
            // Validate IP header version (should be IPv4 = 4)
            if ((ip_packet[0] >> 4) != 4) {
                printf("[TUNNEL-RESP] Invalid IP version: %u (expected 4)\n", (ip_packet[0] >> 4));
                continue;
            }
            
            // Find flow by flow_id
            flow_t* flow = find_flow_by_id(flow_id);
            if (flow == NULL) {
                printf("[TUNNEL-RESP] Flow %u not found, dropping response packet\n", flow_id);
                continue;
            }
            
            // Parse IP packet to get TCP header
            PWINDIVERT_IPHDR ip_header;
            PWINDIVERT_TCPHDR tcp_header;
            PWINDIVERT_IPV6HDR ip6_header;
            UINT8 ip_proto;
            PVOID payload;
            UINT payload_len;
            
            if (!WinDivertHelperParsePacket(ip_packet, ip_packet_len, &ip_header, &ip6_header, &ip_proto, 
                                            NULL, NULL, &tcp_header, NULL, &payload, &payload_len, NULL, NULL)) {
                printf("[TUNNEL-RESP] Failed to parse IP packet for flow %u\n", flow_id);
                continue;
            }
            
            // Only process IPv4 TCP packets
            if (ip_header == NULL || ip_proto != IPPROTO_TCP || tcp_header == NULL) {
                printf("[TUNNEL-RESP] Not IPv4 TCP packet for flow %u\n", flow_id);
                continue;
            }
            
            // Validate IP header TotalLength matches actual packet length
            // IP header TotalLength is in network byte order (big-endian)
            uint16_t ip_total_len = ntohs(ip_header->Length);
            if (ip_total_len != ip_packet_len) {
                printf("[TUNNEL-RESP] IP header TotalLength mismatch: header says %u, actual packet is %u (fixing)\n", 
                    ip_total_len, ip_packet_len);
                // Fix the IP header TotalLength to match actual packet length
                ip_header->Length = htons((uint16_t)ip_packet_len);
            }
            
            // Validate IP header checksum (should be 0 before recalculation, but might be set)
            // We'll recalculate it anyway, but log if it's suspicious
            
            // Adjust TCP sequence/ACK numbers for inbound packets (proxy->client)
            adjust_tcp_seq_ack_inbound(flow, tcp_header, payload_len);
            
            // Rewrite source IP/port to ORIGINAL SERVER (client expects responses from original server)
            // The client's TCP stack is waiting for responses from the original destination
            // because we dropped the original SYN packet, so it never established connection with proxy
            ip_header->SrcAddr = flow->orig_dst_ip; // network order - use original server IP
            tcp_header->SrcPort = htons(flow->orig_dst_port); // convert to network order - use original server port
            
            // Rewrite destination IP/port to client
            ip_header->DstAddr = flow->client_ip; // network order
            tcp_header->DstPort = htons(flow->client_port); // convert to network order
            
            // Update flow last seen time
            flow->last_seen = time(NULL);
            
            // Recompute checksums
            // For WinDivert, we need to provide an address structure for checksum calculation
            WINDIVERT_ADDRESS addr;
            memset(&addr, 0, sizeof(addr));
            // Set layer: WINDIVERT_LAYER_NETWORK (0) for IP packets
            addr.Layer = 0;
            // Set event: WINDIVERT_NETWORK_EVENT (0) for normal packets
            addr.Event = 0;
            // WinDivert determines direction from the handle (hIn = inbound)
            // But we should still provide address for checksum calculation
            // Set IP and TCP checksums to 0 before recalculation (WinDivertHelperCalcChecksums does this automatically)
            WinDivertHelperCalcChecksums(ip_packet, ip_packet_len, &addr, 0);
            
            // Verify packet structure one more time before injection
            // Re-parse to ensure everything is valid
            PWINDIVERT_IPHDR verify_ip_header;
            PWINDIVERT_TCPHDR verify_tcp_header;
            if (!WinDivertHelperParsePacket(ip_packet, ip_packet_len, &verify_ip_header, NULL, NULL, 
                                            NULL, NULL, &verify_tcp_header, NULL, NULL, NULL, NULL, NULL)) {
                printf("[TUNNEL-RESP] Failed to re-parse packet after modification for flow %u\n", flow_id);
                continue;
            }
            
            // Inject packet into network (as inbound packet from server to client)
            // Using hInj (injection handle) which has no filter restrictions
            // This allows us to inject packets with any source IP
            printf("[FLOW-9-CLIENT] Injecting response packet into network...\n");
            if (!WinDivertSend(hIn, ip_packet, ip_packet_len, &addr, NULL)) {
                // Note: hIn is the parameter name in the function, but it's actually hInj passed from main
                DWORD error = GetLastError();
                printf("[FLOW-9-CLIENT] ERROR: Failed to inject response packet for flow %u: %u (0x%x)\n", flow_id, error, error);
                // Debug: print packet details including checksums
                // Read checksums directly from packet bytes (IP checksum is at offset 10, TCP checksum is in TCP header)
                uint16_t ip_checksum = 0;
                uint16_t tcp_checksum = 0;
                if (ip_packet_len >= 12) {
                    ip_checksum = (uint16_t)((ip_packet[10] << 8) | ip_packet[11]);
                }
                if (tcp_header != NULL) {
                    tcp_checksum = tcp_header->Checksum;
                }
                printf("[TUNNEL-RESP] Packet details: len=%u, IP_TotalLen=%u, src=%u.%u.%u.%u:%u, dst=%u.%u.%u.%u:%u, IP_Checksum=0x%04x, TCP_Checksum=0x%04x\n",
                    ip_packet_len,
                    (unsigned)ntohs(ip_header->Length),
                    (unsigned)((ntohl(ip_header->SrcAddr) >> 24) & 0xFF),
                    (unsigned)((ntohl(ip_header->SrcAddr) >> 16) & 0xFF),
                    (unsigned)((ntohl(ip_header->SrcAddr) >> 8) & 0xFF),
                    (unsigned)(ntohl(ip_header->SrcAddr) & 0xFF),
                    (unsigned)ntohs(tcp_header->SrcPort),
                    (unsigned)((ntohl(ip_header->DstAddr) >> 24) & 0xFF),
                    (unsigned)((ntohl(ip_header->DstAddr) >> 16) & 0xFF),
                    (unsigned)((ntohl(ip_header->DstAddr) >> 8) & 0xFF),
                    (unsigned)(ntohl(ip_header->DstAddr) & 0xFF),
                    (unsigned)ntohs(tcp_header->DstPort),
                    (unsigned)ip_checksum,
                    (unsigned)ntohs(tcp_checksum));
            } else {
                uint32_t client_ip_host = ntohl(flow->client_ip);
                uint32_t orig_dst_host = ntohl(flow->orig_dst_ip);
                printf("[FLOW-9-CLIENT] SUCCESS: Injected response for flow %u\n", flow_id);
                printf("[FLOW-9-CLIENT] Response: %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u [packet_len:%u]\n",
                    (unsigned)((orig_dst_host >> 24) & 0xFF),
                    (unsigned)((orig_dst_host >> 16) & 0xFF),
                    (unsigned)((orig_dst_host >> 8) & 0xFF),
                    (unsigned)(orig_dst_host & 0xFF),
                    (unsigned)flow->orig_dst_port,
                    (unsigned)((client_ip_host >> 24) & 0xFF),
                    (unsigned)((client_ip_host >> 16) & 0xFF),
                    (unsigned)((client_ip_host >> 8) & 0xFF),
                    (unsigned)(client_ip_host & 0xFF),
                    (unsigned)flow->client_port,
                    (unsigned)ip_packet_len);
                printf("[FLOW-9-CLIENT] === RESPONSE INJECTION COMPLETE ===\n");
            }
        } else if (msg_type == MSG_TYPE_ERROR) {
            printf("[TUNNEL-RESP] Received error message from server\n");
            // Continue processing
        } else if (msg_type == MSG_TYPE_ACK) {
            // ACK messages can be received (e.g., keepalive), just ignore
            printf("[TUNNEL-RESP] Received ACK message (ignoring)\n");
        } else {
            // Unknown message type - might be due to stream misalignment
            // This could happen if we read from the wrong position
            printf("[TUNNEL-RESP] Unknown message type: 0x%02x (payload_len=%u) - possible stream misalignment\n", msg_type, buffer_len);
            // Don't break the loop - continue trying to read valid messages
            // The next read should hopefully align correctly
        }
    }
    
    printf("[TUNNEL-RESP] Thread exiting\n");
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
    HANDLE hOut = INVALID_HANDLE_VALUE, hIn = INVALID_HANDLE_VALUE, hInj = INVALID_HANDLE_VALUE, hLocal = INVALID_HANDLE_VALUE;
    char filter_out[256];
    char filter_in[256];
    char filter_inject[256];
    DWORD tid;
    HANDLE thOut = NULL, thIn = NULL, thTunnelKeepalive = NULL, thTunnelResp = NULL, tLocal = NULL;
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
    
    // Set socket to non-blocking mode for SSL operations
    // This allows SSL_read to return immediately when no data is available
    u_long mode = 1; // 1 = non-blocking, 0 = blocking
    if (ioctlsocket(g_tunnel_sockfd, FIONBIO, &mode) != 0) {
        fprintf(stderr, "[TUNNEL] Failed to set socket to non-blocking: %d\n", WSAGetLastError());
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    printf("[TUNNEL] Socket set to non-blocking mode\n");
    
    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(443); // Tunnel server port (HTTPS port - conventional)
    if (inet_pton(AF_INET, "54.164.94.236", &serv_addr.sin_addr) <= 0) {
        fprintf(stderr, "[TUNNEL] Invalid address\n");
        closesocket(g_tunnel_sockfd);
        WSACleanup();
        return 1;
    }
    
    printf("[TUNNEL] Connecting to Tserver:443...\n");
    if (connect(g_tunnel_sockfd, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            fprintf(stderr, "[TUNNEL] connect failed: %d\n", err);
            closesocket(g_tunnel_sockfd);
            WSACleanup();
            return 1;
        }
        // WSAEWOULDBLOCK is expected for non-blocking socket - wait for connection
        fd_set write_fds;
        FD_ZERO(&write_fds);
        FD_SET(g_tunnel_sockfd, &write_fds);
        struct timeval timeout;
        timeout.tv_sec = 10;
        timeout.tv_usec = 0;
        if (select(0, NULL, &write_fds, NULL, &timeout) <= 0) {
            fprintf(stderr, "[TUNNEL] Connection timeout\n");
            closesocket(g_tunnel_sockfd);
            WSACleanup();
            return 1;
        }
    }
    printf("[TUNNEL] Connected to tunnel server\n");
    
    // Attach TLS to socket
    g_ssl_tunnel = SSL_new(g_ssl_ctx);
    SSL_set_fd(g_ssl_tunnel, (int)g_tunnel_sockfd);
    
    // Set SSL to auto-retry on WANT_READ/WANT_WRITE (for non-blocking sockets)
    SSL_set_mode(g_ssl_tunnel, SSL_MODE_AUTO_RETRY);
    
    printf("[TUNNEL] Performing TLS handshake...\n");
    // For non-blocking sockets, SSL_connect may need multiple calls
    int ssl_ret;
    while ((ssl_ret = SSL_connect(g_ssl_tunnel)) <= 0) {
        int err = SSL_get_error(g_ssl_tunnel, ssl_ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            // Wait for socket to be ready
            fd_set read_fds, write_fds;
            FD_ZERO(&read_fds);
            FD_ZERO(&write_fds);
            if (err == SSL_ERROR_WANT_READ) {
                FD_SET(g_tunnel_sockfd, &read_fds);
            } else {
                FD_SET(g_tunnel_sockfd, &write_fds);
            }
            struct timeval timeout;
            timeout.tv_sec = 10;
            timeout.tv_usec = 0;
            if (select(0, &read_fds, &write_fds, NULL, &timeout) <= 0) {
                fprintf(stderr, "[TUNNEL] TLS handshake timeout\n");
                SSL_free(g_ssl_tunnel);
                closesocket(g_tunnel_sockfd);
                WSACleanup();
                return 1;
            }
            continue; // Retry SSL_connect
        } else {
            fprintf(stderr, "[TUNNEL] TLS handshake failed: error %d\n", err);
            ERR_print_errors_fp(stderr);
            SSL_free(g_ssl_tunnel);
            closesocket(g_tunnel_sockfd);
            WSACleanup();
            return 1;
        }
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
    // For non-blocking sockets, we need to retry on -2 (would block)
    uint8_t msg_type;
    char ack_buffer[512];
    uint16_t ack_len = sizeof(ack_buffer);
    
    printf("[TUNNEL] Waiting for ACK...\n");
    int ack_retries = 0;
    int ack_result;
    while ((ack_result = recv_tunnel_message(g_ssl_tunnel, &msg_type, ack_buffer, &ack_len)) < 0) {
        if (ack_result == -2) {
            // Would block - wait and retry
            ack_retries++;
            if (ack_retries > 1000) { // 10 seconds max (1000 * 10ms)
                fprintf(stderr, "[TUNNEL] ACK timeout (waited 10 seconds)\n");
                SSL_free(g_ssl_tunnel);
                closesocket(g_tunnel_sockfd);
                WSACleanup();
                return 1;
            }
            Sleep(10);
            continue;
        } else {
            // Real error
            fprintf(stderr, "[TUNNEL] Failed to receive ACK: %d\n", ack_result);
            SSL_free(g_ssl_tunnel);
            closesocket(g_tunnel_sockfd);
            WSACleanup();
            return 1;
        }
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
    // Create a separate handle for injection without filter restrictions
    // This handle is only used for WinDivertSend, not WinDivertRecv
    sprintf(filter_inject, "inbound and ip and tcp");

    printf("Opening WinDivert handles...\n");
    printf("Outbound filter: %s\n", filter_out);
    printf("Inbound filter : %s\n", filter_in);
    printf("Injection filter: %s\n", filter_inject);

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

    // Create a separate handle for injection (no filter restrictions)
    hInj = WinDivertOpen(filter_inject, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (hInj == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "WinDivertOpen(injection) failed: %u\n", GetLastError());
        WinDivertClose(hOut);
        WinDivertClose(hIn);
        return 1;
    }
    
    // Store injection handle globally for SYN-ACK injection
    g_hInj = hInj;

 
    // spawn threads
    thOut = CreateThread(NULL, 0, outbound_thread, hOut, 0, &tid);
    thIn = CreateThread(NULL, 0, inbound_thread, hIn, 0, &tid);
    
    // Start tunnel keepalive thread (monitors authentication connection)
    thTunnelKeepalive = CreateThread(NULL, 0, tunnel_keepalive_thread, NULL, 0, &tid);
    if (thTunnelKeepalive == NULL) {
        fprintf(stderr, "Failed to create tunnel keepalive thread\n");
        WinDivertClose(hOut);
        WinDivertClose(hIn);
        if (hInj != INVALID_HANDLE_VALUE) WinDivertClose(hInj);
        return 1;
    }
    
    // Start tunnel response thread (receives and injects response packets from tunnel)
    // Use hInj (injection handle) instead of hIn to avoid filter restrictions
    thTunnelResp = CreateThread(NULL, 0, tunnel_response_thread, hInj, 0, &tid);
    if (thTunnelResp == NULL) {
        fprintf(stderr, "Failed to create tunnel response thread\n");
        CloseHandle(thTunnelKeepalive);
        WinDivertClose(hOut);
        WinDivertClose(hIn);
        if (hInj != INVALID_HANDLE_VALUE) WinDivertClose(hInj);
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
    if (thTunnelResp) CloseHandle(thTunnelResp);
    //CloseHandle(tLocal);

    WinDivertClose(hOut);
    WinDivertClose(hIn);
    if (hInj != INVALID_HANDLE_VALUE) WinDivertClose(hInj);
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

 
 
 
 
 
 