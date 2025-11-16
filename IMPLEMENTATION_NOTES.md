# Implementation Notes: Connection Map Flow

## Current Implementation Status

### ✅ Implemented Features

1. **Connection Map Structure** - ✅ Complete
   - `ConnectionTuple` struct with 4-tuple (SrcIP, SrcPort, DstIP, DstPort)
   - `connectionMap` to store connection → device_id mappings
   - Thread-safe with `devicesMux` RWMutex

2. **Connection Registration** - ✅ Complete
   - `RegisterConnection()` - Registers new connections with device_id
   - `UnregisterConnection()` - Cleans up when connection closes
   - Automatic cleanup in `HandleConnection` defer

3. **Device Identification** - ✅ Complete (with fallbacks)
   - `GetDeviceIDForConnection()` - Looks up existing connections
   - `GetDeviceIDByUniqueIdentifier()` - Uses pending connection notifications
   - `IsIPAuthenticated()` - Fallback for IP-based authentication

4. **Request Handler Integration** - ✅ Complete
   - `device_id` stored in `ConnContext.DeviceID`
   - Available in `RequestModifier.Request()` via `flow.ConnContext.DeviceID`
   - Domain blocking implemented in `requestHandler.go`

### ⚠️ Partial Implementation

1. **TCP Options Extraction** - ⚠️ Stub Implementation
   - `extractDeviceIDFromTCPOptions()` exists but returns `false`
   - **Limitation**: By the time `HandleConnection()` is called, the TCP connection is already established
   - The SYN packet with TCP options has already been processed by the kernel
   - **Solution**: Use alternative mechanisms (see below)

## Actual Flow (Current Implementation)

### Method 1: Pending Connection Notifications (Primary)

```
┌─────────────────────────────────────────────────────────────┐
│ Device sends CONNECTION_START message via TLS tunnel        │
│ (before making the actual TCP connection)                   │
│ Message: {device_id, clientIP, srcPort}                     │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ TunnelServer.HandleConnectionStart()                        │
│ Stores: pendingConnections["clientIP:srcPort"] = device_id │
│ (Expires in 30 seconds if connection doesn't arrive)        │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ Device makes TCP connection (SYN packet arrives)           │
│ Source: clientIP:srcPort                                    │
│ Destination: dstIP:dstPort                                 │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ TransparentProxyHandler.HandleConnection()                  │
│ 1. Extract: clientIP, srcPort, dstIP, dstPort              │
│ 2. Call: GetDeviceIDByUniqueIdentifier(clientIP, srcPort)  │
│ 3. Lookup: pendingConnections["clientIP:srcPort"]          │
│ 4. Result: device_id found!                                 │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ RegisterConnection(clientIP, srcPort, dstIP, dstPort,      │
│                    device_id)                               │
│ Stores: connectionMap[tuple] = device_id                     │
│ CleanupPendingConnection(clientIP, srcPort)                  │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ Subsequent Packets (ACK, Data, etc.)                       │
│ Use: GetDeviceIDForConnection() → connectionMap lookup     │
└─────────────────────────────────────────────────────────────┘
```

### Method 2: Source Port Tracking (Fallback)

```
┌─────────────────────────────────────────────────────────────┐
│ Device makes connection (no CONNECTION_START message)      │
│ Source: clientIP:srcPort                                    │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ GetDeviceIDByUniqueIdentifier()                            │
│ Strategy 2: Check if srcPort seen before for any device     │
│ Looks at: deviceConn.SourcePorts[srcPort]                   │
│ (Updated when connections are registered)                   │
└─────────────────────────────────────────────────────────────┘
```

### Method 3: Single Device Per IP (Fallback)

```
┌─────────────────────────────────────────────────────────────┐
│ GetDeviceIDByUniqueIdentifier()                            │
│ Strategy 3: If only one device from this IP, return it      │
│ Checks: len(authenticatedIPs[ipStr]) == 1                   │
└─────────────────────────────────────────────────────────────┘
```

### Method 4: Most Recent Device (Last Resort)

```
┌─────────────────────────────────────────────────────────────┐
│ IsIPAuthenticated()                                         │
│ Returns: most recently active device_id from this IP        │
│ (Based on LastActivity timestamp)                           │
└─────────────────────────────────────────────────────────────┘
```

## TCP Options Extraction Limitation

### Why TCP Options Can't Be Extracted

1. **Timing Issue**: 
   - `HandleConnection()` is called **after** the TCP connection is established
   - The SYN packet with TCP options was already processed by the kernel
   - The TCP connection is in ESTABLISHED state, not SYN_RECEIVED

2. **Kernel Processing**:
   - TCP options are parsed by the kernel during handshake
   - They're not accessible via standard `net.Conn` interface
   - Would require raw socket access or packet capture

### Possible Solutions

#### Option A: Raw Socket Packet Capture (Complex)
```go
// Would require:
// 1. Create raw socket with IPPROTO_TCP
// 2. Capture packets before kernel processes them
// 3. Parse TCP header and options
// 4. Match SYN packets to connections
// 5. Extract device_id from option kind 0xFD
// 
// Challenges:
// - Requires root/privileged access
// - Complex packet matching logic
// - Performance overhead
// - Platform-specific (Linux vs Windows)
```

#### Option B: CONNECTION_START Messages (Current - Recommended)
```go
// Device sends notification before making connection:
// 1. Device calls HandleConnectionStart(deviceID, clientIP, srcPort)
// 2. Server stores in pendingConnections map
// 3. When connection arrives, lookup by "clientIP:srcPort"
// 4. Register connection with device_id
//
// Advantages:
// - Works reliably
// - No raw socket needed
// - Cross-platform
// - Simple implementation
```

#### Option C: Source Port Ranges (Heuristic)
```go
// Assign port ranges to devices:
// - Device 1: ports 50000-50999
// - Device 2: ports 51000-51999
// 
// Limitations:
// - Not reliable if ports are reused
// - Requires coordination
```

## Recommended Approach

**Use CONNECTION_START messages** (Method 1) as the primary mechanism:

1. **Client-side (main-ext.c)**:
   - Before making a connection, send CONNECTION_START message via TLS tunnel
   - Include: device_id, clientIP, srcPort (or let server detect IP)
   - Then make the actual TCP connection

2. **Server-side (tunnelServer.go)**:
   - `HandleConnectionStart()` stores pending connection
   - `GetDeviceIDByUniqueIdentifier()` looks up pending connection
   - `RegisterConnection()` registers the connection
   - `CleanupPendingConnection()` removes pending entry

3. **Fallback Chain**:
   - Try pending connection notification (Method 1)
   - Try source port tracking (Method 2)
   - Try single device per IP (Method 3)
   - Use most recent device (Method 4)

## Code Flow Verification

### ✅ Matches CONNECTION_MAP_FLOW.md

1. **Connection Registration**: ✅
   - `RegisterConnection()` creates `ConnectionTuple` and stores in `connectionMap`
   - Matches documented flow

2. **Subsequent Packet Lookup**: ✅
   - `GetDeviceIDForConnection()` looks up from `connectionMap`
   - Matches documented flow

3. **Connection Cleanup**: ✅
   - `UnregisterConnection()` removes from `connectionMap`
   - Matches documented flow

### ⚠️ Differs from CONNECTION_MAP_FLOW.md

1. **TCP Options Extraction**: 
   - Documented: Extract from SYN packet TCP options
   - Actual: Use CONNECTION_START messages (more reliable)

2. **Initial Device Identification**:
   - Documented: Extract device_id from TCP options
   - Actual: Use pending connection notifications or fallbacks

## Testing Recommendations

1. **Test with CONNECTION_START messages**:
   - Device sends notification before connection
   - Verify connection is registered correctly
   - Verify subsequent packets use correct device_id

2. **Test fallback mechanisms**:
   - Test without CONNECTION_START (should use fallbacks)
   - Test with multiple devices from same IP
   - Test connection cleanup

3. **Test domain blocking**:
   - Block domain for device-d1
   - Verify device-d1 is blocked
   - Verify device-d2 is not blocked

## Future Enhancements

1. **Implement TCP Options Extraction** (if needed):
   - Use gopacket library for packet capture
   - Capture SYN packets before kernel processing
   - Parse TCP options to extract device_id
   - Match to connections

2. **Improve Source Port Tracking**:
   - Track port ranges per device
   - Use heuristics for better identification

3. **Add Connection Statistics**:
   - Track connection count per device
   - Monitor connection patterns
   - Detect anomalies

