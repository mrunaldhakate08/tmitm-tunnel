package proxy

import (
	"fmt"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
)

// startPacketCapture starts raw socket packet capture to extract device_id from TCP options
// This requires root/admin privileges
func (h *TransparentProxyHandler) startPacketCapture() {
	// Wait a bit for the handler to be fully initialized
	time.Sleep(1 * time.Second)

	// Try to start packet capture using raw socket
	err := h.capturePacketsRawSocket()
	if err != nil {
		log.Warnf("[PACKET-CAPTURE] Failed to start raw socket capture: %v", err)
		log.Warnf("[PACKET-CAPTURE] Packet capture requires root/admin privileges")
		log.Warnf("[PACKET-CAPTURE] Device_id extraction from TCP options will not work without packet capture")
		log.Warnf("[PACKET-CAPTURE] Falling back to tunnel server authentication (may have collisions)")
	}
}

// capturePacketsRawSocket captures packets using raw socket (Linux AF_PACKET)
// This requires root privileges
func (h *TransparentProxyHandler) capturePacketsRawSocket() error {
	// Create raw socket to capture IP packets
	// On Linux, we use AF_PACKET socket with SOCK_RAW
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return fmt.Errorf("failed to create raw socket (requires root): %w", err)
	}
	defer syscall.Close(fd)

	// Set socket to non-blocking mode
	if err := syscall.SetNonblock(fd, true); err != nil {
		return fmt.Errorf("failed to set non-blocking mode: %w", err)
	}

	// Bind to all interfaces (empty interface name)
	var addr syscall.SockaddrLinklayer
	addr.Protocol = htons(syscall.ETH_P_IP)
	addr.Ifindex = 0 // 0 means all interfaces

	if err := syscall.Bind(fd, &addr); err != nil {
		return fmt.Errorf("failed to bind raw socket: %w", err)
	}

	log.Infof("[PACKET-CAPTURE] Raw socket packet capture started successfully")
	log.Infof("[PACKET-CAPTURE] Capturing packets to extract device_id from TCP options")

	// Buffer for captured packets
	buffer := make([]byte, 65536)

	// Capture packets in a loop
	for {
		// Read packet from raw socket
		n, _, err := syscall.Recvfrom(fd, buffer, 0)
		if err != nil {
			// Check if it's a non-blocking error (EAGAIN/EWOULDBLOCK)
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				// No packet available, sleep briefly and continue
				time.Sleep(10 * time.Millisecond)
				continue
			}

			// Check if socket was closed
			if err == syscall.EBADF {
				log.Infof("[PACKET-CAPTURE] Raw socket closed, stopping capture")
				return nil
			}

			log.Debugf("[PACKET-CAPTURE] Error reading packet: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}

		if n == 0 {
			continue
		}

		// Process the captured packet
		// Skip Ethernet header (14 bytes) to get IP packet
		if n < 14 {
			continue
		}

		ipPacket := buffer[14:n]

		// Process packet to extract device_id from TCP options
		if h.packetCapture != nil {
			if err := h.packetCapture.ProcessPacket(ipPacket); err != nil {
				log.Debugf("[PACKET-CAPTURE] Error processing packet: %v", err)
			}
		}
	}
}

// htons converts a 16-bit integer from host byte order to network byte order
func htons(i uint16) uint16 {
	return (i<<8)&0xff00 | i>>8
}
