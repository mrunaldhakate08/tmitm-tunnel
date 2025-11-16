package proxy

import (
	"fmt"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// packetConnectionTuple represents a connection tuple for packet capture
// Using strings for IPs to make it a valid map key
type packetConnectionTuple struct {
	SrcIP   string
	SrcPort uint16
	DstIP   string
	DstPort uint16
}

// packetInfo stores device_id extracted from a packet
type packetInfo struct {
	DeviceID string
	LastSeen time.Time
}

// PacketCaptureDeviceID captures raw packets and extracts device_id from TCP options
// It maintains a temporary map of connection tuples to device_id
type PacketCaptureDeviceID struct {
	// Temporary storage: connection tuple -> device_id (from most recent packet)
	// This is used to match device_id to connections when HandleConnection is called
	// Entries are automatically cleaned up after 5 seconds
	recentPackets map[packetConnectionTuple]packetInfo
	packetMux     sync.RWMutex
	cleanupTicker *time.Ticker
	stopChan      chan struct{}
}

// NewPacketCaptureDeviceID creates a new packet capture device ID extractor
func NewPacketCaptureDeviceID() *PacketCaptureDeviceID {
	pc := &PacketCaptureDeviceID{
		recentPackets: make(map[packetConnectionTuple]packetInfo),
		stopChan:      make(chan struct{}),
		cleanupTicker: time.NewTicker(5 * time.Second),
	}

	// Start cleanup goroutine
	go pc.cleanup()

	return pc
}

// Stop stops the packet capture and cleanup
func (pc *PacketCaptureDeviceID) Stop() {
	close(pc.stopChan)
	pc.cleanupTicker.Stop()
}

// ProcessPacket processes a raw IP packet and extracts device_id from TCP options
// packet should be the IP packet data (without Ethernet header)
func (pc *PacketCaptureDeviceID) ProcessPacket(packet []byte) error {
	// Validate packet length
	if len(packet) < 20 {
		return nil // Too short to be a valid IP packet
	}

	deviceID, err := extractDeviceIDFromPacket(packet)
	if err != nil {
		// Not a TCP packet or parsing error - ignore silently
		return nil
	}
	if deviceID == "" {
		return nil // No device_id in this packet
	}

	packetTuple, err := extractConnectionTupleFromPacket(packet)
	if err != nil {
		return fmt.Errorf("failed to extract connection tuple: %w", err)
	}

	pc.packetMux.Lock()
	pc.recentPackets[packetTuple] = packetInfo{
		DeviceID: deviceID,
		LastSeen: time.Now(),
	}
	pc.packetMux.Unlock()

	log.Debugf("[PACKET-CAPTURE] Extracted device_id %s from packet: %s:%d -> %s:%d",
		deviceID, packetTuple.SrcIP, packetTuple.SrcPort, packetTuple.DstIP, packetTuple.DstPort)

	return nil
}

// GetDeviceIDForConnection retrieves the device_id for a given connection tuple
// Returns the device_id and true if found, empty string and false otherwise
func (pc *PacketCaptureDeviceID) GetDeviceIDForConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) (string, bool) {
	tuple := packetConnectionTuple{
		SrcIP:   srcIP.String(),
		SrcPort: srcPort,
		DstIP:   dstIP.String(),
		DstPort: dstPort,
	}

	pc.packetMux.RLock()
	defer pc.packetMux.RUnlock()

	info, found := pc.recentPackets[tuple]
	if !found {
		return "", false
	}

	// Check if entry is still valid (not expired)
	if time.Since(info.LastSeen) > 5*time.Second {
		return "", false
	}

	return info.DeviceID, true
}

// cleanup removes expired entries from the map
func (pc *PacketCaptureDeviceID) cleanup() {
	for {
		select {
		case <-pc.stopChan:
			return
		case <-pc.cleanupTicker.C:
			pc.packetMux.Lock()
			now := time.Now()
			for tuple, info := range pc.recentPackets {
				if now.Sub(info.LastSeen) > 5*time.Second {
					delete(pc.recentPackets, tuple)
				}
			}
			pc.packetMux.Unlock()
		}
	}
}

// extractConnectionTupleFromPacket extracts connection tuple (srcIP, srcPort, dstIP, dstPort) from IP packet
func extractConnectionTupleFromPacket(packet []byte) (packetConnectionTuple, error) {
	if len(packet) < 20 {
		return packetConnectionTuple{}, fmt.Errorf("packet too short for IP header")
	}

	// Parse IP header
	ipVersion := (packet[0] >> 4) & 0x0F
	if ipVersion != 4 {
		return packetConnectionTuple{}, fmt.Errorf("not IPv4 packet")
	}

	ipHeaderLen := int((packet[0] & 0x0F) * 4)

	// Validate IP header length (minimum is 20 bytes = 5 words * 4)
	if ipHeaderLen < 20 {
		return packetConnectionTuple{}, fmt.Errorf("invalid IP header length: %d (minimum 20)", ipHeaderLen)
	}

	if len(packet) < ipHeaderLen {
		return packetConnectionTuple{}, fmt.Errorf("packet too short for IP header (need %d bytes, have %d)", ipHeaderLen, len(packet))
	}

	// Validate we have enough bytes for IP addresses
	if len(packet) < 20 {
		return packetConnectionTuple{}, fmt.Errorf("packet too short for IP addresses")
	}

	srcIP := net.IP(packet[12:16])
	dstIP := net.IP(packet[16:20])

	// Parse TCP header
	tcpStart := ipHeaderLen
	if len(packet) < tcpStart+20 {
		return packetConnectionTuple{}, fmt.Errorf("packet too short for TCP header (need %d bytes, have %d)", tcpStart+20, len(packet))
	}

	// Validate we have enough bytes for TCP ports
	if len(packet) < tcpStart+4 {
		return packetConnectionTuple{}, fmt.Errorf("packet too short for TCP ports")
	}

	srcPort := uint16(packet[tcpStart])<<8 | uint16(packet[tcpStart+1])
	dstPort := uint16(packet[tcpStart+2])<<8 | uint16(packet[tcpStart+3])

	return packetConnectionTuple{
		SrcIP:   srcIP.String(),
		SrcPort: srcPort,
		DstIP:   dstIP.String(),
		DstPort: dstPort,
	}, nil
}

// extractDeviceIDFromPacket extracts device_id from TCP options in a raw IP packet
// Returns device_id string if found, empty string otherwise
func extractDeviceIDFromPacket(packet []byte) (string, error) {
	if len(packet) < 20 {
		return "", fmt.Errorf("packet too short for IP header")
	}

	// Parse IP header
	ipVersion := (packet[0] >> 4) & 0x0F
	if ipVersion != 4 {
		return "", fmt.Errorf("not IPv4 packet")
	}

	ipHeaderLen := int((packet[0] & 0x0F) * 4)
	if len(packet) < ipHeaderLen+20 {
		return "", fmt.Errorf("packet too short for TCP header")
	}

	// Parse TCP header
	tcpStart := ipHeaderLen
	if len(packet) < tcpStart+20 {
		return "", fmt.Errorf("packet too short for TCP header")
	}

	// Get TCP header length (in 4-byte words)
	tcpHeaderLen := int((packet[tcpStart+12] >> 4) * 4)

	// Validate TCP header length (minimum is 20 bytes = 5 words * 4)
	if tcpHeaderLen < 20 {
		return "", fmt.Errorf("invalid TCP header length: %d (minimum 20)", tcpHeaderLen)
	}

	if len(packet) < tcpStart+tcpHeaderLen {
		return "", fmt.Errorf("packet too short for TCP header (need %d bytes, have %d)", tcpStart+tcpHeaderLen, len(packet))
	}

	// Parse TCP options
	tcpOptionsStart := tcpStart + 20
	tcpOptionsEnd := tcpStart + tcpHeaderLen

	// Validate that we have options to parse
	if tcpOptionsEnd <= tcpOptionsStart {
		return "", nil // No TCP options in this packet
	}

	// Ensure we don't exceed packet bounds
	if tcpOptionsEnd > len(packet) {
		tcpOptionsEnd = len(packet)
	}

	if tcpOptionsEnd <= tcpOptionsStart {
		return "", nil // No valid options range
	}

	return parseTCPOptionsForDeviceID(packet[tcpOptionsStart:tcpOptionsEnd])
}

// TCP option constants
const (
	TCP_OPT_END       = 0x00 // End of options list
	TCP_OPT_NOP       = 0x01 // No operation
	TCP_OPT_DEVICE_ID = 0xFD // Custom option for device_id
)

// parseTCPOptionsForDeviceID parses TCP options and extracts device_id (kind 0xFD)
func parseTCPOptionsForDeviceID(options []byte) (string, error) {
	if len(options) == 0 {
		return "", nil
	}

	i := 0
	for i < len(options) {
		kind := options[i]

		// End of options
		if kind == TCP_OPT_END {
			break
		}

		// NOP - skip
		if kind == TCP_OPT_NOP {
			i++
			continue
		}

		// Need at least 2 bytes for kind and length
		if i+1 >= len(options) {
			break
		}

		length := int(options[i+1])
		if length < 2 || length > len(options)-i {
			break // Invalid length
		}

		// Check if this is our device_id option
		if kind == TCP_OPT_DEVICE_ID {
			// Option format: [kind=0xFD][length][device_id string]
			// device_id starts at offset 2
			deviceIDLen := length - 2
			if deviceIDLen > 0 && deviceIDLen <= 200 {
				deviceID := string(options[i+2 : i+2+deviceIDLen])
				return deviceID, nil
			}
		}

		// Move to next option
		i += length
	}

	return "", nil // No device_id found
}
