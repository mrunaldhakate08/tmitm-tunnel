# Packet Capture Setup for TCP Options Extraction

## Overview

Since device_id is now embedded in TCP options of **ALL packets** (SYN, ACK, data, FIN), we need to capture packets **before** the kernel processes them to extract the device_id.

## Implementation Status

### ✅ Client-Side (main-ext.c)
- **COMPLETE**: `add_device_id_tcp_option()` now adds device_id to ALL packets
- Device_id is embedded in TCP options (kind=0xFD) in every packet

### ⚠️ Server-Side (transparent.go)
- **PARTIAL**: TCP options extractor is implemented but needs packet capture
- `TCPOptionsExtractor` can parse TCP options from raw packets
- Need to set up raw socket packet capture to feed packets to extractor

## Required Setup

### Option 1: Raw Socket Packet Capture (Recommended)

Use a raw socket to capture packets before the kernel processes them:

```go
// In serverLauncher.go or transparent.go
func startPacketCapture(extractor *TCPOptionsExtractor) error {
    // Create raw socket
    conn, err := net.ListenPacket("ip4:tcp", "0.0.0.0")
    if err != nil {
        return fmt.Errorf("failed to create raw socket: %w", err)
    }
    
    // Set socket options to receive all packets (requires root)
    // On Linux: IP_PKTINFO, IP_HDRINCL
    // On Windows: Different approach needed
    
    go func() {
        buffer := make([]byte, 65536)
        for {
            n, _, err := conn.ReadFrom(buffer)
            if err != nil {
                log.Errorf("[PACKET-CAPTURE] Error reading packet: %v", err)
                continue
            }
            
            // Extract device_id from packet
            deviceID, err := extractor.ExtractDeviceIDFromPacket(buffer[:n])
            if err != nil {
                // Not a TCP packet or parsing error - ignore
                continue
            }
            
            if deviceID != "" {
                log.Debugf("[PACKET-CAPTURE] Extracted device_id: %s", deviceID)
            }
        }
    }()
    
    return nil
}
```

### Option 2: Use gopacket Library (Easier)

```go
import "github.com/google/gopacket"
import "github.com/google/gopacket/pcap"

func startPacketCaptureWithGopacket(extractor *TCPOptionsExtractor) error {
    // Open live capture on interface
    handle, err := pcap.OpenLive("eth0", 65536, true, pcap.BlockForever)
    if err != nil {
        return fmt.Errorf("failed to open interface: %w", err)
    }
    
    // Set filter to only capture TCP packets to our port
    err = handle.SetBPFFilter("tcp and port 443")
    if err != nil {
        return fmt.Errorf("failed to set filter: %w", err)
    }
    
    packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
    
    go func() {
        for packet := range packetSource.Packets() {
            // Get IP layer
            ipLayer := packet.Layer(layers.LayerTypeIPv4)
            if ipLayer == nil {
                continue
            }
            
            ip, _ := ipLayer.(*layers.IPv4)
            
            // Get TCP layer
            tcpLayer := packet.Layer(layers.LayerTypeTCP)
            if tcpLayer == nil {
                continue
            }
            
            tcp, _ := tcpLayer.(*layers.TCP)
            
            // Extract device_id from TCP options
            deviceID := extractDeviceIDFromTCPOptionsLayer(tcp)
            if deviceID != "" {
                // Store in extractor
                tuple := ConnectionTuple{
                    SrcIP:   ip.SrcIP.String(),
                    SrcPort: uint16(tcp.SrcPort),
                    DstIP:   ip.DstIP.String(),
                    DstPort: uint16(tcp.DstPort),
                }
                
                extractor.mapMux.Lock()
                extractor.deviceIDMap[tuple] = deviceID
                extractor.mapMux.Unlock()
                
                log.Debugf("[PACKET-CAPTURE] Extracted device_id %s from packet", deviceID)
            }
        }
    }()
    
    return nil
}

func extractDeviceIDFromTCPOptionsLayer(tcp *layers.TCP) string {
    for _, opt := range tcp.Options {
        if opt.OptionType == 0xFD { // TCP_OPT_DEVICE_ID
            return string(opt.OptionData)
        }
    }
    return ""
}
```

### Option 3: iptables + NFQUEUE (Linux)

Use iptables to redirect packets to userspace via NFQUEUE:

```bash
# Redirect TCP packets to port 443 to NFQUEUE
iptables -A INPUT -p tcp --dport 443 -j NFQUEUE --queue-num 0
```

Then use libnetfilter_queue to receive packets in Go.

## Current Implementation

The `TCPOptionsExtractor` is ready to use, but needs packet capture to be set up. Currently:

1. ✅ Client adds device_id to ALL packets in TCP options
2. ✅ Server has `TCPOptionsExtractor` to parse TCP options
3. ⚠️ Need to set up packet capture to feed packets to extractor

## Next Steps

1. **Choose packet capture method** (gopacket recommended for ease)
2. **Add packet capture to serverLauncher.go** before starting transparent proxy
3. **Test with multiple devices** from same IP to verify device_id extraction
4. **Verify domain blocking** works correctly per device

## Testing

Once packet capture is set up:

1. Start server with packet capture enabled
2. Connect device 1 (device_id: "d1") and make connection
3. Connect device 2 (device_id: "d2") from same IP
4. Verify logs show correct device_id extraction
5. Test domain blocking for device 1 only

## Notes

- **Root/Admin access required** for raw socket packet capture
- **Performance**: Packet capture adds overhead - monitor CPU usage
- **Security**: Ensure packet capture doesn't expose sensitive data
- **Platform**: Different approaches needed for Linux vs Windows

