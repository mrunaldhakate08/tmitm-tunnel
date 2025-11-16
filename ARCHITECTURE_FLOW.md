# Architecture Flow Diagram

## Overview
This document describes the flow of packets through the authenticated transparent proxy system.

## Components

1. **Client (main-ext.c)**: Windows machine with WinDivert that intercepts and redirects traffic
2. **Tunnel Server (port 442)**: TLS server for device authentication
3. **Transparent Proxy (port 443)**: MITM proxy that processes authenticated traffic

---

## Flow Diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         CLIENT (Windows Machine)                        │
│                                                                         │
│  ┌──────────────┐                                                      │
│  │  Application │  (Browser, curl, etc.)                             │
│  │  (User App)  │                                                      │
│  └──────┬───────┘                                                      │
│         │                                                               │
│         │ TCP Connection Request                                       │
│         │ (e.g., https://example.com:443)                              │
│         ▼                                                               │
│  ┌──────────────────────────────────────────────────────────────┐     │
│  │                    WinDivert (Kernel)                         │     │
│  │  Intercepts ALL outbound TCP packets                         │     │
│  └──────┬───────────────────────────────────────────────────────┘     │
│         │                                                               │
│         │ Intercepted Packet                                           │
│         ▼                                                               │
│  ┌──────────────────────────────────────────────────────────────┐     │
│  │              main-ext.c (User Space)                         │     │
│  │                                                              │     │
│  │  ┌────────────────────────────────────────────────────┐     │     │
│  │  │  Outbound Thread                                   │     │     │
│  │  │  - Captures intercepted packets                   │     │     │
│  │  │  - Checks: g_tunnel_authenticated?                │     │     │
│  │  │    YES → Redirect to server:443                   │     │     │
│  │  │    NO  → Drop packet                               │     │     │
│  │  └────────────────────────────────────────────────────┘     │     │
│  │                                                              │     │
│  │  ┌────────────────────────────────────────────────────┐     │     │
│  │  │  Inbound Thread                                    │     │     │
│  │  │  - Receives responses from server:443              │     │     │
│  │  │  - Rewrites source IP/port back to original server │     │     │
│  │  │  - Injects back to network stack                    │     │     │
│  │  └────────────────────────────────────────────────────┘     │     │
│  │                                                              │     │
│  │  ┌────────────────────────────────────────────────────┐     │     │
│  │  │  Authentication Thread (Port 442)                  │     │     │
│  │  │  - Connects to server:442 (TLS)                    │     │     │
│  │  │  - Sends: {"device_id": "asdfg-1234-12345-123asd"}  │     │     │
│  │  │  - Receives: {"status": "authenticated"}           │     │     │
│  │  │  - Sets: g_tunnel_authenticated = 1                │     │     │
│  │  │  - Keeps connection alive (keepalive thread)        │     │     │
│  │  └────────────────────────────────────────────────────┘     │     │
│  └──────────────────────────────────────────────────────────────┘     │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ TLS (Port 442) - Authentication Only
                                    │ TCP (Port 443) - Data Traffic
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         SERVER (Cloud/Linux)                           │
│                                                                         │
│  ┌──────────────────────────────────────────────────────────────┐     │
│  │  Tunnel Server (Port 442)                                    │     │
│  │  - Accepts TLS connections                                   │     │
│  │  - Receives HELLO with device_id                            │     │
│  │  - Validates device_id against hardcoded list                │     │
│  │  - Maps: Client IP → device_id                              │     │
│  │  - Sends ACK: {"status": "authenticated"}                   │     │
│  │  - Keeps connection alive for monitoring                    │     │
│  └──────────────────────────────────────────────────────────────┘     │
│                                    │                                    │
│                                    │ IP Mapping:                        │
│                                    │ 103.197.74.80 → asdfg-1234-...    │
│                                    ▼                                    │
│  ┌──────────────────────────────────────────────────────────────┐     │
│  │  Transparent Proxy (Port 443)                                │     │
│  │  - Listens on :443                                           │     │
│  │  - Receives redirected TCP connections                       │     │
│  │  - Checks: Is source IP authenticated?                      │     │
│  │    - Looks up IP in authenticatedIPs map                    │     │
│  │    - Verifies device_id is still valid                      │     │
│  │  - If authenticated: Process through MITM proxy            │     │
│  │  - If not: Reject connection                                 │     │
│  │                                                              │     │
│  │  ┌────────────────────────────────────────────────────┐     │     │
│  │  │  MITM Processing                                   │     │     │
│  │  │  - Extract original destination (from SNI/Host)   │     │     │
│  │  │  - Generate certificate for HTTPS                  │     │     │
│  │  │  - Forward to actual destination                    │     │     │
│  │  │  - Intercept/modify responses                       │     │     │
│  │  │  - Send response back to client                     │     │     │
│  │  └────────────────────────────────────────────────────┘     │     │
│  └──────────────────────────────────────────────────────────────┘     │
│                                    │                                    │
│                                    │ Forward to actual destination      │
│                                    ▼                                    │
│                          ┌──────────────────┐                          │
│                          │  Internet        │                          │
│                          │  (example.com)   │                          │
│                          └──────────────────┘                          │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Step-by-Step Flow

### Phase 1: Authentication (One-time, on startup)

```
1. Client starts main-ext.c
2. Client connects to server:442 (TLS)
3. Client sends: {"msg_type":"HELLO","device_id":"asdfg-1234-12345-123asd"}
4. Server validates device_id against hardcoded list
5. Server maps: Client IP (103.197.74.80) → device_id
6. Server sends: {"msg_type":"ACK","status":"authenticated"}
7. Client sets: g_tunnel_authenticated = 1
8. Both sides keep connection alive (for monitoring)
```

### Phase 2: Data Traffic (Ongoing)

```
┌─────────────┐
│ Application │
│ (Browser)   │
└──────┬──────┘
       │
       │ 1. Request: https://example.com
       ▼
┌─────────────────┐
│ WinDivert       │ Intercepts packet
│ (Kernel)        │
└──────┬──────────┘
       │
       │ 2. Packet captured
       ▼
┌─────────────────┐
│ Outbound Thread │
│ main-ext.c      │
└──────┬──────────┘
       │
       │ 3. Check: g_tunnel_authenticated?
       │    YES → Continue
       │    NO  → Drop packet
       │
       │ 4. Rewrite destination:
       │    Original: example.com:443
       │    New:      server:443
       │
       │ 5. Adjust TCP seq/ACK numbers
       │
       │ 6. Recompute checksums
       │
       │ 7. Inject back to network stack
       ▼
┌─────────────────┐
│ Network Stack   │ Sends to server:443
└──────┬──────────┘
       │
       │ 8. TCP connection to server:443
       ▼
┌─────────────────┐
│ Transparent      │
│ Proxy (Port 443) │
└──────┬──────────┘
       │
       │ 9. Extract source IP: 103.197.74.80
       │
       │ 10. Check authentication:
       │     - Look up IP in authenticatedIPs map
       │     - Found: 103.197.74.80 → asdfg-1234-...
       │     - Verify device_id is still valid
       │     - If valid: Continue
       │     - If invalid: Reject
       │
       │ 11. Extract original destination:
       │     - From TLS SNI or HTTP Host header
       │     - Original: example.com:443
       │
       │ 12. Generate MITM certificate for example.com
       │
       │ 13. Forward to actual example.com:443
       │
       │ 14. Receive response from example.com
       │
       │ 15. Process/modify response (if needed)
       │
       │ 16. Send response back to client
       ▼
┌─────────────────┐
│ Network Stack   │ Response from server:443
└──────┬──────────┘
       │
       │ 17. Response packet arrives
       ▼
┌─────────────────┐
│ Inbound Thread  │
│ main-ext.c      │
└──────┬──────────┘
       │
       │ 18. Find flow by client IP:port
       │
       │ 19. Rewrite source:
       │     From: server:443
       │     To:   example.com:443 (original server)
       │
       │ 20. Adjust TCP seq/ACK numbers
       │
       │ 21. Recompute checksums
       │
       │ 22. Inject back to network stack
       ▼
┌─────────────────┐
│ Network Stack   │ Response appears to come from example.com
└──────┬──────────┘
       │
       │ 23. Response delivered to application
       ▼
┌─────────────┐
│ Application │ Receives response
│ (Browser)   │
└─────────────┘
```

---

## Key Points

1. **Authentication is device_id based**: Server validates device_id, not just IP
2. **IP mapping is temporary**: Only valid while authentication connection is alive
3. **Two separate connections**:
   - Port 442: Authentication (TLS, long-lived)
   - Port 443: Data traffic (TCP, per-connection)
4. **Transparent to application**: Application doesn't know traffic is being proxied
5. **WinDivert does the magic**: Intercepts at kernel level, no app configuration needed

---

## Security Flow

```
Client IP Authentication Check:
┌─────────────────────────────────────┐
│ Transparent Proxy receives packet   │
│ Source IP: 103.197.74.80            │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│ Check: authenticatedIPs[IP]          │
│ Result: "asdfg-1234-12345-123asd"   │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│ Check: Is device_id still valid?     │
│ - Look up device in devices map      │
│ - Check: IsAuthenticated == true?    │
│ - Check: Connection still alive?     │
└──────────────┬──────────────────────┘
               │
        ┌───────┴───────┐
        │               │
        ▼               ▼
   Valid          Invalid
        │               │
        │               │
        ▼               ▼
┌──────────────┐  ┌──────────────┐
│ Process      │  │ Reject       │
│ Packet       │  │ Connection   │
└──────────────┘  └──────────────┘
```

---

## Port Usage

- **Port 442**: TLS tunnel for authentication only
  - Client → Server: HELLO with device_id
  - Server → Client: ACK with status
  - Connection kept alive for monitoring

- **Port 443**: Transparent proxy for data traffic
  - Client → Server: Redirected TCP connections
  - Server → Client: Proxied responses
  - Each application connection uses this

---

## Error Scenarios

1. **Authentication fails**: Client receives "rejected", packets are dropped
2. **Auth connection drops**: IP mapping removed, subsequent packets rejected
3. **Invalid device_id**: Server rejects, client doesn't set authenticated flag
4. **IP not in map**: Transparent proxy rejects connection

