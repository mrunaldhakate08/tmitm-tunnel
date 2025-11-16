# Device Identification and Per-Device Filtering

## Overview

When multiple devices share the same IP (NAT scenario), we need to identify which device each connection belongs to. This document explains how the system tracks connections and how to implement per-device filtering.

## How It Works

### 1. Connection Tracking

Each TCP connection is tracked by its **4-tuple**:
- Source IP
- Source Port  
- Destination IP
- Destination Port

When a connection is established, it's registered with a `device_id`. All subsequent packets from that connection are associated with the same `device_id`.

### 2. Device Identification Flow

```
New Connection Arrives:
├── Extract: src_ip, src_port, dst_ip, dst_port
├── Check: Is this connection already registered?
│   ├── YES → Use existing device_id
│   └── NO  → New connection
│       ├── Check: Is IP authenticated?
│       ├── Get list of valid device_ids for this IP
│       ├── Use heuristic to identify device (currently: first valid device_id)
│       └── Register connection with device_id
└── Store device_id in context for proxy handlers
```

### 3. Current Limitation

**Problem**: When a NEW connection arrives from an IP with multiple devices, we can't reliably determine which device it belongs to just from the IP.

**Current Solution**: Uses the first valid device_id from that IP (fallback).

**Better Solutions** (for future enhancement):
- Track most recently active device_id per IP
- Use port range heuristics (if devices use different port ranges)
- Track connection patterns per device
- Require client to send device_id in first packet (requires client changes)

## Usage Example: Block Domain for Specific Device

Here's how to implement domain blocking for a specific device:

```go
// In your proxy handler or addon
func (h *TransparentProxyHandler) handleHTTPSConnectionWithPeek(ctx context.Context, conn net.Conn, originalDst *net.TCPAddr) error {
    // Get device_id from context
    deviceID, ok := GetDeviceIDFromContext(ctx)
    if !ok {
        log.Warnf("[TRANSPARENT] No device_id in context")
        // Handle as unauthenticated or use default behavior
    }
    
    // Extract hostname from TLS SNI
    hostname := extractHostnameFromTLS(conn)
    
    // Check if this device should be blocked from this domain
    if shouldBlockDomain(deviceID, hostname) {
        log.Warnf("[TRANSPARENT] Blocking domain %s for device_id: %s", hostname, deviceID)
        // Send block page or close connection
        return sendBlockPage(conn, deviceID, hostname)
    }
    
    // Continue with normal proxy processing
    return h.proxy.transparentHandler.handleHTTPSConnection(ctx, conn, originalDst)
}

// Example blocking logic
func shouldBlockDomain(deviceID, hostname string) bool {
    // Define blocking rules per device
    blockedDomains := map[string][]string{
        "device-d1": {"xecurify.com", "blocked-site.com"},
        "device-d2": {"another-blocked.com"},
    }
    
    domains, exists := blockedDomains[deviceID]
    if !exists {
        return false // No blocking rules for this device
    }
    
    for _, blocked := range domains {
        if hostname == blocked || strings.HasSuffix(hostname, "."+blocked) {
            return true
        }
    }
    
    return false
}
```

## API Reference

### Get Device ID from Context

```go
import "mitmproxyComponents/mitmproxy/proxy"

deviceID, ok := proxy.GetDeviceIDFromContext(ctx)
if !ok {
    // No device_id in context
}
```

### Register/Unregister Connections (Internal)

These are called automatically by the transparent proxy handler:
- `RegisterConnection(srcIP, srcPort, dstIP, dstPort, deviceID)` - Called when connection is established
- `UnregisterConnection(srcIP, srcPort, dstIP, dstPort)` - Called when connection closes

### Get Device ID for Connection

```go
deviceID, found := tunnelServer.GetDeviceIDForConnection(srcIP, srcPort, dstIP, dstPort)
```

## Implementation Details

### Connection Tuple Structure

```go
type ConnectionTuple struct {
    SrcIP   string  // Source IP (client)
    SrcPort uint16  // Source port (client)
    DstIP   string  // Destination IP (server)
    DstPort uint16  // Destination port (server)
}
```

### Storage

- `connectionMap`: Maps `ConnectionTuple` → `device_id`
- Automatically cleaned up when connections close
- Thread-safe with `devicesMux` lock

## Example: Per-Device Domain Blocking

```go
// In transparent.go or your custom handler
func (h *TransparentProxyHandler) HandleConnection(ctx context.Context, conn net.Conn) error {
    // ... authentication check ...
    
    // Get device_id from context (set during authentication)
    deviceID, ok := GetDeviceIDFromContext(ctx)
    if !ok {
        return fmt.Errorf("device_id not found in context")
    }
    
    // Get original destination
    originalDst, err := h.originalDst.GetOriginalDestination(conn)
    if err != nil {
        return h.handleConnectionWithPeek(ctx, conn)
    }
    
    // Extract hostname
    hostname := originalDst.IP.String() // Or extract from SNI for HTTPS
    
    // Check blocking rules
    if isDomainBlocked(deviceID, hostname) {
        log.Warnf("[BLOCK] Blocking %s for device_id: %s", hostname, deviceID)
        return sendBlockResponse(conn, deviceID, hostname)
    }
    
    // Continue with normal processing
    // ... rest of handler ...
}

func isDomainBlocked(deviceID, hostname string) bool {
    // Your blocking rules
    rules := map[string][]string{
        "device-d1": {"xecurify.com"},
        "device-d2": {}, // No blocking for d2
    }
    
    blockedDomains, exists := rules[deviceID]
    if !exists {
        return false
    }
    
    for _, domain := range blockedDomains {
        if hostname == domain || strings.HasSuffix(hostname, "."+domain) {
            return true
        }
    }
    
    return false
}
```

## Current Behavior

1. **New Connection**: 
   - If IP has multiple devices → Uses first valid device_id (fallback)
   - Registers connection with that device_id
   - All subsequent packets from this connection use the same device_id

2. **Existing Connection**:
   - Looks up connection tuple in `connectionMap`
   - Returns the registered device_id
   - Accurate identification

3. **Connection Cleanup**:
   - Automatically unregisters when connection closes
   - Prevents memory leaks

## Future Enhancements

1. **Better Device Identification for New Connections**:
   - Track most recently active device per IP
   - Use connection timing patterns
   - Port range heuristics

2. **Device Activity Tracking**:
   - Track last activity time per device
   - Use for better identification

3. **Connection Patterns**:
   - Learn connection patterns per device
   - Use for identification

## Notes

- Connection tracking is per TCP connection (4-tuple)
- Device_id is stored in context and available throughout the request lifecycle
- Connections are automatically cleaned up when they close
- Thread-safe implementation with proper locking

