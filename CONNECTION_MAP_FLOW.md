# Connection Map Structure and Flow

## Map Structure

### 1. ConnectionTuple (Key)
```go
type ConnectionTuple struct {
    SrcIP   string  // Client IP (e.g., "192.168.1.50")
    SrcPort uint16  // Client source port (e.g., 54321)
    DstIP   string  // Destination IP (e.g., "93.184.216.34" for example.com)
    DstPort uint16  // Destination port (e.g., 443 for HTTPS)
}
```

### 2. Connection Map (Storage)
```go
connectionMap map[ConnectionTuple]string
// Maps: (SrcIP, SrcPort, DstIP, DstPort) -> device_id
// Example:
// {
//   {"192.168.1.50", 54321, "93.184.216.34", 443}: "asdfg-1234-12345-123asd",
//   {"192.168.1.50", 54322, "93.184.216.34", 443}: "bsdfg-1234-12345-123asd",
// }
```

## Complete Flow

### Step 1: SYN Packet Arrives (First Packet)

```
Client Device 1 (d1) sends SYN packet to example.com:443
├── Source: 192.168.1.50:54321
├── Destination: 93.184.216.34:443
└── TCP Options: [kind=0xFD, length=25, device_id="asdfg-1234-12345-123asd"]
```

**Server Side (transparent.go):**
```go
// 1. Extract device_id from TCP options
deviceIDFromTCPOpts, foundInTCPOpts := extractDeviceIDFromTCPOptions(conn)
// Result: deviceIDFromTCPOpts = "asdfg-1234-12345-123asd", foundInTCPOpts = true

// 2. Create ConnectionTuple
tuple := ConnectionTuple{
    SrcIP:   "192.168.1.50",
    SrcPort: 54321,
    DstIP:   "93.184.216.34",
    DstPort: 443,
}

// 3. Register connection in map
connectionMap[tuple] = "asdfg-1234-12345-123asd"

// Map state after registration:
// {
//   {"192.168.1.50", 54321, "93.184.216.34", 443}: "asdfg-1234-12345-123asd"
// }
```

### Step 2: Subsequent Packets (ACK, Data, etc.)

```
Client Device 1 (d1) sends ACK/data packet
├── Source: 192.168.1.50:54321
├── Destination: 93.184.216.34:443
└── NO device_id in packet (only SYN had it)
```

**Server Side (transparent.go):**
```go
// 1. Create ConnectionTuple from packet
tuple := ConnectionTuple{
    SrcIP:   "192.168.1.50",
    SrcPort: 54321,
    DstIP:   "93.184.216.34",
    DstPort: 443,
}

// 2. Lookup device_id from map
deviceID, found := connectionMap[tuple]
// Result: deviceID = "asdfg-1234-12345-123asd", found = true

// 3. Use device_id for request processing
// All subsequent packets use the same device_id from the map
```

## Code Flow Diagram

```
┌─────────────────────────────────────────────────────────────┐
│ SYN Packet Arrives (with device_id in TCP options)         │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ extractDeviceIDFromTCPOptions(conn)                         │
│ Returns: deviceID = "asdfg-1234-12345-123asd", found = true│
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ RegisterConnection(clientIP, srcPort, dstIP, dstPort,       │
│                    deviceID)                                 │
│                                                              │
│ Creates: ConnectionTuple{                                    │
│   SrcIP: "192.168.1.50",                                    │
│   SrcPort: 54321,                                           │
│   DstIP: "93.184.216.34",                                   │
│   DstPort: 443                                              │
│ }                                                            │
│                                                              │
│ Stores: connectionMap[tuple] = "asdfg-1234-12345-123asd"   │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ Subsequent Packets Arrive (ACK, Data, etc.)                 │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ GetDeviceIDForConnection(clientIP, srcPort, dstIP, dstPort) │
│                                                              │
│ Creates: ConnectionTuple{                                    │
│   SrcIP: "192.168.1.50",                                    │
│   SrcPort: 54321,                                           │
│   DstIP: "93.184.216.34",                                   │
│   DstPort: 443,
    deviceid                                              │
│ }                                                            │
│                                                              │
│                            │
│ Returns: "asdfg-1234-12345-123asd", true                   │
└─────────────────────────────────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ Use device_id for request processing                        │
│ - Apply restrictions                                        │
│ - Log requests                                              │
│ - Block/allow domains                                       │
└─────────────────────────────────────────────────────────────┘
```

## Example with Two Devices

### Device 1 (d1) - device_id: "asdfg-1234-12345-123asd"
```
Connection 1: 192.168.1.50:54321 -> example.com:443
├── SYN packet → Extract device_id → Register
└── Map entry: {"192.168.1.50", 54321, "93.184.216.34", 443} → "asdfg-1234-12345-123asd"

Connection 2: 192.168.1.50:54323 -> xecurify.com:443
├── SYN packet → Extract device_id → Register
└── Map entry: {"192.168.1.50", 54323, "xecurify.com", 443} → "asdfg-1234-12345-123asd"
```

### Device 2 (d2) - dApplication (Browser)              Client (WinDivert)              Server (Proxy)
     │                                    │                              │
     ├─ Request: https://example.com ───>│                              │
     │                                    ├─ Intercept packet            │
     │                                    ├─ Check: authenticated?       │
     │                                    ├─ Rewrite: example.com → server:443
     │                                    ├─ Add device_id to TCP options
     │                                    ├─ Adjust TCP seq/ACK
     │                                    └─────────────────────────────>│
     │                                                                    ├─ Extract source IP
     │                                                                    ├─ Lookup device_id
     │                                                                    ├─ Extract original dest
     │                                                                    ├─ Generate MITM cert
     │                                                                    ├─ Forward to example.com
     │                                                                    │
     │<───────────────────────────────────────────────────────────────────┤
     │                                    │<──────────────────────────────┤
     │                                    ├─ Rewrite: server:443 → example.com
     │                                    ├─ Adjust TCP seq/ACK
     │<───────────────────────────────────┤
     │                                    │                              │evice_id: "bsdfg-1234-12345-123asd"
```
Connection 1: 192.168.1.50:54322 -> example.com:443
├── SYN packet → Extract device_id → Register
└── Map entry: {"192.168.1.50", 54322, "93.184.216.34", 443} → "bsdfg-1234-12345-123asd"

Connection 2: 192.168.1.50:54324 -> xecurify.com:443
├── SYN packet → Extract device_id → Register
└── Map entry: {"192.168.1.50", 54324, "xecurify.com", 443} → "bsdfg-1234-12345-123asd"
```

### Final Map State
```go
connectionMap = {
    {"192.168.1.50", 54321, "93.184.216.34", 443}: "asdfg-1234-12345-123asd",  // d1 -> example.com
    {"192.168.1.50", 54322, "93.184.216.34", 443}: "bsdfg-1234-12345-123asd",  // d2 -> example.com
    {"192.168.1.50", 54323, "xecurify.com", 443}:   "asdfg-1234-12345-123asd",  // d1 -> xecurify.com
    {"192.168.1.50", 54324, "xecurify.com", 443}:   "bsdfg-1234-12345-123asd",  // d2 -> xecurify.com
}
```

## Key Points

1. **4-tuple is unique per connection**: Each TCP connection has a unique combination of (SrcIP, SrcPort, DstIP, DstPort)
2. **SYN packet registers the connection**: When SYN arrives with device_id, it's stored in the map
3. **Subsequent packets use the map**: All ACK, data, and other packets look up device_id from the map
4. **Map persists for connection lifetime**: Entry remains until connection closes (UnregisterConnection)
5. **Thread-safe**: Uses RWMutex for concurrent access

## Cleanup

When connection closes:
```go
UnregisterConnection(srcIP, srcPort, dstIP, dstPort)
// Removes: connectionMap[tuple] = device_id
```

Connection Lifecycle:
1. SYN packet arrives → RegisterConnection() → Creates entry with CreatedAt=now, LastSeen=now
2. Subsequent packets → GetDeviceIDForConnection() → Updates LastSeen=now
3. Connection closes → UnregisterConnection() → Removes entry immediately
4. Background cleanup → Every 1 minute → Removes entries with LastSeen > 5 minutes old




Application (Browser)              Client (WinDivert)              Server (Proxy)
     │                                    │                              │
     ├─ Request: https://example.com ───>│                              │
     │                                    ├─ Intercept packet            │
     │                                    ├─ Check: authenticated?       │
     │                                    ├─ Rewrite: example.com → server:443
     │                                    ├─ Add device_id to TCP options
     │                                    ├─ Adjust TCP seq/ACK
     │                                    └─────────────────────────────>│
     │                                                                    ├─ Extract source IP
     │                                                                    ├─ Lookup device_id
     │                                                                    ├─ Extract original dest
     │                                                                    ├─ Generate MITM cert
     │                                                                    ├─ Forward to example.com
     │                                                                    │
     │<───────────────────────────────────────────────────────────────────┤
     │                                    │<──────────────────────────────┤
     │                                    ├─ Rewrite: server:443 → example.com
     │                                    ├─ Adjust TCP seq/ACK
     │<───────────────────────────────────┤
     │                                    │                              │