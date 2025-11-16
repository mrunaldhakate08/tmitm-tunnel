# Network Flow Diagram

## Horizontal ASCII Flow Diagram

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                    COMPLETE NETWORK FLOW WITH device_id                                      │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────────┘

Application (Browser)              Client (WinDivert + main-ext.c)              Server (Proxy + Tunnel)
     │                                    │                                              │
     │                                    │  ┌──────────────────────────────────────────┐
     │                                    │  │ PHASE 1: AUTHENTICATION (Port 442)      │
     │                                    │  └──────────────────────────────────────────┘
     │                                    │                                              │
     │                                    ├─ TLS Connect to server:442 ────────────────>│
     │                                    │                                              ├─ Accept TLS connection
     │                                    │                                              ├─ Perform TLS handshake
     │                                    │                                              │
     │                                    ├─ Send HELLO {device_id: "d1"} ──────────────>│
     │                                    │                                              ├─ Validate device_id
     │                                    │           # Node Environment - Controls health check and notifications


        |─ Check: device_id in allowed list?
     │                                    │                                              ├─ Store: IP → device_id mapping
     │                                    │                                              │
     │                                    │<─ ACK {status: "authenticated"} ─────────────┤
     │                                    ├─ Set g_tunnel_authenticated = true          │
     │                                    │                                              │
     │                                    │  ┌──────────────────────────────────────────┐
     │                                    │  │ PHASE 2: DATA FLOW (Port 443)            │
     │                                    │  └──────────────────────────────────────────┘
     │                                    │                                              │
     ├─ Request: https://example.com ────>│                                              │
     │                                    ├─ Intercept TCP packet (SYN/ACK/data/FIN)     │
     │                                    │                                              │
     │                                    ├─ Extract: clientIP, srcPort, dstIP, dstPort │
     │                                    │                                              │
     │                                    ├─ Check: g_tunnel_authenticated?              │
     │                                    │   └─ YES: Continue                          │
     │                                    │   └─ NO: Drop packet                        │
     │                                    │                                              │
     │                                    ├─ Get device_id from flow                     │
     │                                    │   └─ device_id = "d1"                       │
     │                                    │                                              │
     │                                    ├─ Add device_id to TCP Options ──────────────┐
     │                                    │   │ TCP Option Format:                      │
     │                                    │   │ [kind=0xFD][length][device_id="d1"]    │
     │                                    │   │ Insert into TCP header options         │
     │                                    │   │ Update TCP header length               │
     │                                    │   └─────────────────────────────────────────┘
     │                                    │                                              │
     │                                    ├─ Rewrite Destination                        │
     │                                    │   └─ example.com:443 → server:443           │
     │                                    │                                              │
     │                                    ├─ Adjust TCP sequence/ACK numbers            │
     │                                    │   └─ For transparent proxying               │
     │                                    │                                              │
     │                                    ├─ Recompute IP/TCP checksums                 │
     │                                    │                                              │
     │                                    └─────────────────────────────────────────────>│
     │                                                                                    │
     │                                                                                    ├─ Packet Capture (Raw Socket)
     │                                                                                    │   └─ Capture BEFORE kernel processing
     │                                                                                    │
     │                                                                                    ├─ TCP Options Extractor
     │                                                                                    │   ├─ Parse IP header
     │                                                                                    │   │   └─ Extract: srcIP, dstIP
     │                                                                                    │   ├─ Parse TCP header
     │                                                                                    │   │   └─ Extract: srcPort, dstPort
     │                                                                                    │   ├─ Parse TCP Options
     │                                                                                    │   │   ├─ Find option kind=0xFD
     │                                                                                    │   │   └─ Extract device_id="d1"
     │                                                                                    │   │
     │                                                                                    │   └─ Store in Connection Map:
     │                                                                                    │       (srcIP, srcPort, dstIP, dstPort) → "d1"
     │                                                                                    │
     │                                                                                    ├─ HandleConnection()
     │                                                                                    │   ├─ Extract: clientIP, srcPort, dstIP, dstPort
     │                                                                                    │   │
     │                                                                                    │   ├─ Lookup device_id from Connection Map
     │                                                                                    │   │   └─ Get: device_id="d1"
     │                                                                                    │   │
     │                                                                                    │   ├─ Store device_id in ConnContext
     │                                                                                    │   │   └─ connCtx.DeviceID = "d1"
     │                                                                                    │   │
     │                                                                                    │   ├─ Store device_id in Context
     │                                                                                    │   │   └─ ctx = WithValue(ctx, DeviceIDKey, "d1")
     │                                                                                    │   │
     │                                                                                    │   └─ Create Flow with device_id
     │                                                                                    │
     │                                                                                    ├─ Extract Original Destination
     │                                                                                    │   └─ example.com:443 (from SO_ORIGINAL_DST or SNI)
     │                                                                                    │
     │                                                                                    ├─ Generate MITM Certificate
     │                                                                                    │   └─ For example.com (if HTTPS)
     │                                                                                    │
     │                                                                                    ├─ Request Handler
     │                                                                                    │   ├─ Get device_id from flow.ConnContext.DeviceID
     │                                                                                    │   │   └─ device_id = "d1"
     │                                                                                    │   │
     │                                                                                    │   ├─ Extract hostname from request
     │                                                                                    │   │   └─ hostname = "example.com"
     │                                                                                    │   │
     │                                                                                    │   ├─ Check: shouldBlockDomain("d1", "example.com")
     │                                                                                    │   │   ├─ Lookup blocking rules for device_id="d1"
     │                                                                                    │   │   ├─ Check if "example.com" is blocked
     │                                                                                    │   │   └─ Return: blocked? true/false
     │                                                                                    │   │
     │                                                                                    │   ├─ IF BLOCKED:
     │                                                                                    │   │   └─ Return 403 Block Response
     │                                                                                    │   │       └─ Block page HTML
     │                                                                                    │   │
     │                                                                                    │   └─ IF ALLOWED:
     │                                                                                    │       └─ Continue processing
     │                                                                                    │
     │                                                                                    ├─ Forward to example.com:443
     │                                                                                    │   └─ Establish connection to destination
     │                                                                                    │
     │                                                                                    │
     │<───────────────────────────────────────────────────────────────────────────────────┤
     │                                    │<───────────────────────────────────────────────┤
     │                                    ├─ Receive Response from server                  │
     │                                    │                                              │
     │                                    ├─ Rewrite Source                              │
     │                                    │   └─ server:443 → example.com:443            │
     │                                    │                                              │
     │                                    ├─ Adjust TCP sequence/ACK numbers            │
     │                                    │   └─ For transparent proxying               │
     │                                    │                                              │
     │                                    ├─ Recompute IP/TCP checksums                 │
     │                                    │                                              │
     │<───────────────────────────────────┤                                              │
     │                                    │                                              │
```

## Multiple Devices Flow (Same IP)

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                          MULTIPLE DEVICES FROM SAME IP (NAT Scenario)                                        │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────────┘

Device 1 (d1)                    Device 2 (d2)                    Client (WinDivert)              Server
     │                                │                                │                              │
     │                                │                                │  ┌──────────────────────────┐
     │                                │                                │  │ AUTHENTICATION           │
     │                                │                                │  └──────────────────────────┘
     │                                │                                │                              │
     ├─ TLS Connect ──────────────────┼───────────────────────────────>│                              │
     │                                │                                ├─ Send HELLO {device_id:"d1"}│
     │                                │                                │                              ├─ Store: IP → "d1"
     │                                │                                │<─ ACK {authenticated} ───────┤
     │                                │                                │                              │
     │                                ├─ TLS Connect ──────────────────>│                              │
     │                                │                                ├─ Send HELLO {device_id:"d2"}│
     │                                │                                │                              ├─ Store: IP → "d1", "d2"
     │                                │                                │<─ ACK {authenticated} ───────┤
     │                                │                                │                              │
     │                                │                                │  ┌──────────────────────────┐
     │                                │                                │  │ DATA FLOW                │
     │                                │                                │  └──────────────────────────┘
     │                                │                                │                              │
     ├─ Request: example.com ─────────┼───────────────────────────────>│                              │
     │   srcPort: 54321               │                                ├─ Intercept packet            │
     │                                │                                ├─ Get device_id = "d1"       │
     │                                │                                ├─ Add device_id to TCP opts │
     │                                │                                │   └─ [0xFD][len]["d1"]      │
     │                                │                                └─────────────────────────────>│
     │                                │                                                               │
     │                                │                                ┌───────────────────────────────┤
     │                                │                                │ Extract device_id="d1"       │
     │                                │                                │ Store: (IP, 54321, ...) → "d1"│
     │                                │                                │                              │
     │                                ├─ Request: example.com ─────────>│                              │
     │                                    srcPort: 54322               ├─ Intercept packet            │
     │                                │                                ├─ Get device_id = "d2"       │
     │                                │                                ├─ Add device_id to TCP opts │
     │                                │                                │   └─ [0xFD][len]["d2"]      │
     │                                │                                └─────────────────────────────>│
     │                                │                                                               │
     │                                │                                ┌───────────────────────────────┤
     │                                │                                │ Extract device_id="d2"       │
     │                                │                                │ Store: (IP, 54322, ...) → "d2"│
     │                                │                                │                              │
     │                                │                                │ Connection Map:              │
     │                                │                                │ {IP, 54321, ...} → "d1"      │
     │                                │                                │ {IP, 54322, ...} → "d2"      │
     │                                │                                │                              │
     │                                │                                ├─ Request Handler            │
     │                                │                                │   ├─ Connection 1: device_id="d1"
     │                                │                                │   │   └─ Check rules for "d1"
     │                                │                                │   └─ Connection 2: device_id="d2"
     │                                │                                │       └─ Check rules for "d2"
     │                                │                                │                              │
```

## Packet Modification Details

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                    PACKET MODIFICATION WITH device_id                                        │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────────┘

Original Packet (from Application):
┌─────────────────────────────────────────────────────────────────┐
│ IP Header                                                       │
│ ├─ Src: 192.168.1.50                                           │
│ └─ Dst: 93.184.216.34 (example.com)                            │
├─────────────────────────────────────────────────────────────────┤
│ TCP Header                                                      │
│ ├─ Src Port: 54321                                             │
│ ├─ Dst Port: 443                                               │
│ ├─ Flags: SYN                                                  │
│ └─ Options: [existing options...]                              │
├─────────────────────────────────────────────────────────────────┤
│ Payload (if any)                                                │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    [WinDivert Intercepts]
                              │
                              ▼
Modified Packet (after main-ext.c processing):
┌─────────────────────────────────────────────────────────────────┐
│ IP Header                                                       │
│ ├─ Src: 192.168.1.50                                           │
│ └─ Dst: 54.164.94.236 (server:443) ← REWRITTEN                │
├─────────────────────────────────────────────────────────────────┤
│ TCP Header                                                      │
│ ├─ Src Port: 54321                                             │
│ ├─ Dst Port: 443                                               │
│ ├─ Flags: SYN                                                  │
│ ├─ Options: [existing options...]                               │
│ └─ NEW: [kind=0xFD][length=25][device_id="d1"] ← ADDED        │
│     └─ TCP Option Kind: 0xFD (experimental)                     │
│     └─ Length: 2 + device_id_len                               │
│     └─ Device ID: "d1" (null-terminated)                       │
│     └─ Padding: NOP bytes (4-byte aligned)                      │
├─────────────────────────────────────────────────────────────────┤
│ Payload (if any)                                                │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    [Sent to Server]
                              │
                              ▼
Server Processing:
┌─────────────────────────────────────────────────────────────────┐
│ 1. Packet Capture (Raw Socket)                                  │
│    └─ Capture BEFORE kernel processes                           │
│                                                                 │
│ 2. TCP Options Extractor                                        │
│    ├─ Parse IP: srcIP=192.168.1.50, dstIP=54.164.94.236        │
│    ├─ Parse TCP: srcPort=54321, dstPort=443                    │
│    ├─ Parse Options: Find kind=0xFD                            │
│    └─ Extract: device_id="d1"                                  │
│                                                                 │
│ 3. Connection Map                                               │
│    └─ Store: (192.168.1.50, 54321, 54.164.94.236, 443) → "d1" │
│                                                                 │
│ 4. HandleConnection()                                           │
│    ├─ Lookup: Get device_id="d1" from map                      │
│    ├─ Store: connCtx.DeviceID = "d1"                           │
│    └─ Create Flow with device_id                                │
│                                                                 │
│ 5. Request Handler                                              │
│    ├─ Get: device_id from flow.ConnContext.DeviceID            │
│    ├─ Extract: hostname = "example.com"                         │
│    ├─ Check: shouldBlockDomain("d1", "example.com")            │
│    └─ Block/Allow based on device_id rules                      │
└─────────────────────────────────────────────────────────────────┘
```

## device_id Operations Summary

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                    ALL device_id OPERATIONS                                                  │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────────┘

CLIENT SIDE:
┌─────────────────────────────────────────────────────────────────┐
│ 1. AUTHENTICATION                                                │
│    ├─ Send HELLO {device_id: "d1"} via TLS tunnel (port 442)   │
│    └─ Receive ACK {status: "authenticated"}                      │
│                                                                 │
│ 2. PACKET INTERCEPTION                                           │
│    ├─ WinDivert intercepts ALL TCP packets                      │
│    └─ main-ext.c processes each packet                          │
│                                                                 │
│ 3. device_id INJECTION (ALL PACKETS)                            │
│    ├─ Get device_id from flow structure                         │
│    ├─ Add to TCP Options:                                       │
│    │   └─ Format: [kind=0xFD][length][device_id string]        │
│    ├─ Insert into TCP header options section                    │
│    ├─ Update TCP header length                                  │
│    └─ Recompute checksums                                       │
│                                                                 │
│ 4. DESTINATION REWRITE                                           │
│    └─ example.com:443 → server:443                              │
└─────────────────────────────────────────────────────────────────┘

SERVER SIDE:
┌─────────────────────────────────────────────────────────────────┐
│ 1. AUTHENTICATION (Port 442)                                    │
│    ├─ Receive HELLO {device_id: "d1"}                           │
│    ├─ Validate device_id against allowed list                  │
│    ├─ Store: authenticatedIPs[clientIP]["d1"] = true           │
│    └─ Send ACK {status: "authenticated"}                        │
│                                                                 │
│ 2. PACKET CAPTURE (Port 443)                                    │
│    ├─ Capture raw packets BEFORE kernel processing              │
│    └─ Feed to TCP Options Extractor                             │
│                                                                 │
│ 3. TCP OPTIONS EXTRACTION                                       │
│    ├─ Parse IP header: Extract srcIP, dstIP                     │
│    ├─ Parse TCP header: Extract srcPort, dstPort                │
│    ├─ Parse TCP Options: Find kind=0xFD                        │
│    └─ Extract device_id string                                  │
│                                                                 │
│ 4. CONNECTION MAPPING                                           │
│    ├─ Create ConnectionTuple: (srcIP, srcPort, dstIP, dstPort)  │
│    ├─ Store: connectionMap[tuple] = device_id                   │
│    └─ Maintain map for connection lifetime                      │
│                                                                 │
│ 5. CONNECTION HANDLING                                          │
│    ├─ HandleConnection() called                                 │
│    ├─ Lookup device_id from Connection Map                     │
│    ├─ Store: connCtx.DeviceID = device_id                       │
│    └─ Store: ctx = WithValue(ctx, DeviceIDKey, device_id)       │
│                                                                 │
│ 6. REQUEST PROCESSING                                           │
│    ├─ Get device_id from flow.ConnContext.DeviceID              │
│    ├─ Extract hostname from request URL                        │
│    ├─ Check: shouldBlockDomain(device_id, hostname)            │
│    └─ Apply per-device restrictions                             │
│                                                                 │
│ 7. CLEANUP                                                      │
│    └─ UnregisterConnection() when connection closes             │
│       └─ Remove from connectionMap                               │
└─────────────────────────────────────────────────────────────────┘
```

## Key Points

1. **device_id is added to ALL packets** (SYN, ACK, data, FIN) in TCP options
2. **TCP Option Format**: `[kind=0xFD][length][device_id string]`
3. **Connection Map**: Maps 4-tuple (srcIP, srcPort, dstIP, dstPort) → device_id
4. **Per-Device Restrictions**: Domain blocking rules applied per device_id
5. **Multiple Devices**: Same IP can have multiple device_ids, distinguished by source port

