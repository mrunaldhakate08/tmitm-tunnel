// windivert_mitm_redirect_service.c
// Modified from original: runs as a Windows service.
//
// Build (MSVC):
//   cl /Ox /MD windivert_mitm_redirect_service.c WinDivert.lib
//
// Usage:
//   windivert_mitm_redirect_service.exe            -> will try to run as service (when started by SCM)
//   windivert_mitm_redirect_service.exe -console   -> run as console app for debugging (no service dispatcher)

#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCKAPI_
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <string.h>
#include <ctype.h>
#include "windivert.h"

#define PROXY_IP_STR "11.11.11.11"
#define PROXY_PORT 443
#define MAX_FLOWS 65536
#define FLOW_TIMEOUT_SECONDS 300
#define BLOCK_IPV6 1

typedef struct {
    uint32_t client_ip;
    uint16_t client_port;
    uint32_t orig_dst_ip;
    uint16_t orig_dst_port;
    time_t last_seen;
    int used;
} flow_t;

static flow_t flows[MAX_FLOWS];
static SRWLOCK flows_lock;

// WinDivert handles (global so service stop can close them)
static HANDLE g_hOut = INVALID_HANDLE_VALUE;
static HANDLE g_hIn  = INVALID_HANDLE_VALUE;

// Thread handles
static HANDLE g_thOut = NULL;
static HANDLE g_thIn  = NULL;

// Service control/status
static SERVICE_STATUS_HANDLE g_statusHandle = NULL;
static SERVICE_STATUS g_status = {0};
static HANDLE g_stopEvent = NULL;

// forward declarations
static uint32_t parse_ip(const char* s);
static int find_flow_by_client(uint32_t client_ip, uint16_t client_port);
static int add_or_update_flow(uint32_t client_ip, uint16_t client_port, uint32_t orig_dst_ip, uint16_t orig_dst_port);
static void cleanup_expired_flows(void);
static int extract_http_url(const uint8_t* payload, UINT payload_len, uint16_t dst_port);
static int extract_tls_sni(const uint8_t* payload, UINT payload_len, uint16_t dst_port);

static void ReportServiceEvent(WORD type, DWORD eventId, const char* msg)
{
    HANDLE hEvent = RegisterEventSourceA(NULL, "WinDivertMITMRedirectService");
    if (hEvent) {
        LPCSTR msgs[1] = { msg };
        ReportEventA(hEvent, type, 0, eventId, NULL, 1, 0, msgs, NULL);
        DeregisterEventSource(hEvent);
    }
}

// find / add / cleanup flow table (no change from your logic)
static uint32_t parse_ip(const char* s)
{
    unsigned a, b, c, d;
    if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    return htonl((a << 24) | (b << 16) | (c << 8) | d);
}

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

static int add_or_update_flow(uint32_t client_ip, uint16_t client_port, uint32_t orig_dst_ip, uint16_t orig_dst_port)
{
    int i;
    time_t now = time(NULL);
    AcquireSRWLockExclusive(&flows_lock);
    for (i = 0; i < MAX_FLOWS; ++i) {
        if (flows[i].used && flows[i].client_ip == client_ip && flows[i].client_port == client_port) {
            flows[i].orig_dst_ip = orig_dst_ip;
            flows[i].orig_dst_port = orig_dst_port;
            flows[i].last_seen = now;
            ReleaseSRWLockExclusive(&flows_lock);
            return i;
        }
    }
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

// payload inspection helpers (same as your original)
static int extract_http_url(const uint8_t* payload, UINT payload_len, uint16_t dst_port)
{
    if (payload == NULL || payload_len < 4) return 0;
    const char* methods[] = { "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS " };
    int is_http = 0, i;
    for (i = 0; i < 7; i++) {
        if (payload_len >= strlen(methods[i]) && memcmp(payload, methods[i], strlen(methods[i])) == 0) {
            is_http = 1; break;
        }
    }
    if (!is_http) return 0;
    int url_start = 0;
    for (i = 0; i < (int)payload_len - 1; i++) { if (payload[i] == ' ') { url_start = i + 1; break; } }
    if (url_start == 0 || url_start >= (int)payload_len) return 0;
    int url_end = url_start;
    for (i = url_start; i < (int)payload_len; i++) {
        if (payload[i] == ' ' || payload[i] == '\r' || payload[i] == '\n') { url_end = i; break; }
    }
    if (url_end <= url_start) url_end = payload_len;
    char host[256] = {0};
    const char* host_header = "Host: ";
    int host_found = 0;
    for (i = 0; i < (int)payload_len - (int)strlen(host_header); i++) {
        if (memcmp(&payload[i], host_header, strlen(host_header)) == 0) {
            int host_start = i + strlen(host_header);
            int host_end = host_start;
            for (int j = host_start; j < (int)payload_len && j < host_start + 255; j++) {
                if (payload[j] == '\r' || payload[j] == '\n') { host_end = j; break; }
            }
            if (host_end > host_start) {
                int host_len = host_end - host_start;
                if (host_len > 255) host_len = 255;
                memcpy(host, &payload[host_start], host_len);
                host[host_len] = '\0';
                host_found = 1;
                break;
            }
        }
    }
    int url_len = url_end - url_start;
    if (url_len > 0 && url_len < 512) {
        char url_path[512];
        memcpy(url_path, &payload[url_start], url_len);
        url_path[url_len] = '\0';
        int clean_len = url_len;
        while (clean_len > 0 && (url_path[clean_len - 1] == ' ' || url_path[clean_len - 1] == '\t')) clean_len--;
        url_path[clean_len] = '\0';
        if (host_found) {
            char buf[1024];
            snprintf(buf, sizeof(buf), "[URL] http://%s%s", host, url_path);
            ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x1000, buf);
        } else {
            char buf[1024];
            snprintf(buf, sizeof(buf), "[URL] http://<unknown-host>%s", url_path);
            ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x1001, buf);
        }
        return 1;
    }
    return 0;
}

static int extract_tls_sni(const uint8_t* payload, UINT payload_len, uint16_t dst_port)
{
    if (payload == NULL || payload_len < 43) return 0;
    if (payload[0] != 0x16 || payload[1] != 0x03) return 0;
    if (payload[5] != 0x01) return 0;
    int offset = 5 + 1 + 3 + 2 + 32;
    if (offset >= (int)payload_len) return 0;
    int session_id_len = payload[offset];
    offset += 1 + session_id_len;
    if (offset + 2 > (int)payload_len) return 0;
    int cipher_suites_len = (payload[offset] << 8) | payload[offset + 1];
    offset += 2 + cipher_suites_len;
    if (offset >= (int)payload_len) return 0;
    int compression_len = payload[offset];
    offset += 1 + compression_len;
    if (offset + 2 > (int)payload_len) return 0;
    int extensions_len = (payload[offset] << 8) | payload[offset + 1];
    offset += 2;
    int extensions_end = offset + extensions_len;
    if (extensions_end > (int)payload_len) extensions_end = payload_len;
    while (offset + 4 <= extensions_end) {
        int ext_type = (payload[offset] << 8) | payload[offset + 1];
        offset += 2;
        int ext_len = (payload[offset] << 8) | payload[offset + 1];
        offset += 2;
        if (ext_type == 0x0000 && ext_len > 5 && offset + ext_len <= extensions_end) {
            if (payload[offset + 2] == 0x00) {
                int name_len = (payload[offset + 3] << 8) | payload[offset + 4];
                if (offset + 5 + name_len <= extensions_end && name_len > 0 && name_len < 256) {
                    char hostname[256];
                    memcpy(hostname, &payload[offset + 5], name_len);
                    hostname[name_len] = '\0';
                    char buf[512];
                    snprintf(buf, sizeof(buf), "[SNI] https://%s:%u", hostname, (unsigned)dst_port);
                    ReportServiceEvent(EVENTLOG_INFORMATION_TYPE, 0x1002, buf);
                    return 1;
                }
            }
        }
        offset += ext_len;
    }
    return 0;
}

// outbound thread: rewrites destination to proxy
DWORD WINAPI outbound_thread(LPVOID arg)
{
    HANDLE handle = (HANDLE)arg;
    UINT8 packet[65536];
    WINDIVERT_ADDRESS addr;
    UINT packet_len;
    PWINDIVERT_IPHDR ip_header;
    PWINDIVERT_TCPHDR tcp_header;

    while (1) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packet_len, &addr)) {
            // WinDivertRecv failed - check if service stopping
            if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) break;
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
        if (ip6_header != NULL) {
            if (ip_proto == IPPROTO_TCP && tcp_header != NULL) {
                // drop IPv6 TCP
                continue;
            } else if (ip_proto == IPPROTO_UDP && udp_header != NULL) {
                uint16_t dst_port = ntohs(udp_header->DstPort);
                if (dst_port != 53) continue;
                WinDivertSend(handle, packet, packet_len, NULL, &addr);
                continue;
            }
            continue;
        }
#endif

        if (ip_header == NULL || tcp_header == NULL) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        uint32_t orig_dst = ip_header->DstAddr;
        uint16_t orig_dst_port = ntohs(tcp_header->DstPort);
        uint32_t client_ip = ip_header->SrcAddr;
        uint16_t client_port = ntohs(tcp_header->SrcPort);

        add_or_update_flow(client_ip, client_port, orig_dst, orig_dst_port);

        if (payload != NULL && payload_len > 0 && tcp_header != NULL) {
            if (payload_len > 0 && (tcp_header->Psh || payload_len > 20)) {
                const uint8_t* payload_data = (const uint8_t*)payload;
                if (extract_http_url(payload_data, payload_len, orig_dst_port)) {
                    // logged inside function
                } else {
                    extract_tls_sni(payload_data, payload_len, orig_dst_port);
                }
            }
        }

        ip_header->DstAddr = parse_ip(PROXY_IP_STR);
        tcp_header->DstPort = htons((uint16_t)PROXY_PORT);

        WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);

        if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
            // send failed
            // continue; // not necessary
        }

        // check for stop
        if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) break;
    }
    return 0;
}

// inbound thread: rewrites source from proxy back to original server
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
            if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) break;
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
        if (ip6_header != NULL) {
            continue;
        }
#endif

        if (ip_header == NULL || tcp_header == NULL) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        uint32_t dst_client_ip = ip_header->DstAddr;
        uint16_t dst_client_port = ntohs(tcp_header->DstPort);

        int idx = find_flow_by_client(dst_client_ip, dst_client_port);
        if (idx < 0) {
            WinDivertSend(handle, packet, packet_len, NULL, &addr);
            continue;
        }

        ip_header->SrcAddr = flows[idx].orig_dst_ip;
        tcp_header->SrcPort = htons(flows[idx].orig_dst_port);

        flows[idx].last_seen = time(NULL);

        WinDivertHelperCalcChecksums(packet, packet_len, &addr, 0);

        if (!WinDivertSend(handle, packet, packet_len, NULL, &addr)) {
            // failed to inject
        }

        if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) break;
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
void WINAPI ServiceMain(DWORD argc, LPSTR *argv)
{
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
    g_thIn  = CreateThread(NULL, 0, inbound_thread, g_hIn, 0, &tid);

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
