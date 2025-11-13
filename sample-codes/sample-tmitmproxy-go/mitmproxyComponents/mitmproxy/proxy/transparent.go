// Package proxy implements transparent MITM proxy mode
// This mode is used when traffic is forwarded at kernel level (e.g., by SWG)
// and the proxy needs to intercept and modify requests/responses
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"
	"unsafe"

	log "github.com/sirupsen/logrus"
)

// OriginalDestination retrieves the original destination address for a transparent proxy connection
// This is platform-specific and used to get the destination that was intercepted at kernel level
type OriginalDestination interface {
	GetOriginalDestination(conn net.Conn) (*net.TCPAddr, error)
	GetOriginalDestinationUDP(conn *net.UDPConn, clientAddr *net.UDPAddr) (*net.UDPAddr, error)
}

// LinuxOriginalDestination implements original destination retrieval for Linux
// Uses SO_ORIGINAL_DST socket option (used by iptables REDIRECT/TPROXY)
type LinuxOriginalDestination struct{}

func (l *LinuxOriginalDestination) GetOriginalDestination(conn net.Conn) (*net.TCPAddr, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, errors.New("connection is not a TCP connection")
	}

	file, err := tcpConn.File()
	if err != nil {
		return nil, fmt.Errorf("failed to get file descriptor: %w", err)
	}
	defer file.Close()

	fd := int(file.Fd())

	// Get socket address to determine if IPv4 or IPv6
	sockAddr, err := syscall.Getsockname(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to get sockname: %w", err)
	}

	// SO_ORIGINAL_DST constant for Linux
	const SO_ORIGINAL_DST = 80
	const SOL_IP = 0
	const SOL_IPV6 = 41

	var addr *net.TCPAddr

	// Check if IPv4 or IPv6 based on socket address
	switch sockAddr := sockAddr.(type) {
	case *syscall.SockaddrInet4:
		// IPv4 original destination
		buf := make([]byte, 16)
		optlen := uint32(len(buf))

		// Use syscall.Syscall6 for getsockopt
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			uintptr(fd),
			uintptr(SOL_IP),
			uintptr(SO_ORIGINAL_DST),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&optlen)),
			0,
		)

		if errno != 0 {
			return nil, fmt.Errorf("failed to get SO_ORIGINAL_DST (IPv4): %v", errno)
		}

		// Parse the result: struct sockaddr_in format
		// Skip first 2 bytes (family), then port (2 bytes), then IP (4 bytes)
		port := binary.BigEndian.Uint16(buf[2:4])
		ip := net.IP(buf[4:8])

		addr = &net.TCPAddr{
			IP:   ip,
			Port: int(port),
		}

	case *syscall.SockaddrInet6:
		// IPv6 original destination
		buf := make([]byte, 28)
		optlen := uint32(len(buf))

		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			uintptr(fd),
			uintptr(SOL_IPV6),
			uintptr(SO_ORIGINAL_DST),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&optlen)),
			0,
		)

		if errno != 0 {
			return nil, fmt.Errorf("failed to get SO_ORIGINAL_DST (IPv6): %v", errno)
		}

		// Parse the result: struct sockaddr_in6 format
		port := binary.BigEndian.Uint16(buf[2:4])
		ip := net.IP(buf[8:24])

		addr = &net.TCPAddr{
			IP:   ip,
			Port: int(port),
		}

	default:
		return nil, fmt.Errorf("unsupported socket address type: %T", sockAddr)
	}

	return addr, nil
}

// GetOriginalDestinationUDP retrieves the original destination for UDP packets
// For UDP with iptables DNAT, SO_ORIGINAL_DST may not work reliably since UDP is connectionless
// This implementation attempts to get the original destination using socket options
// Note: For better UDP support, consider using iptables TPROXY mode instead of DNAT
func (l *LinuxOriginalDestination) GetOriginalDestinationUDP(conn *net.UDPConn, clientAddr *net.UDPAddr) (*net.UDPAddr, error) {
	file, err := conn.File()
	if err != nil {
		return nil, fmt.Errorf("failed to get file descriptor: %w", err)
	}
	defer file.Close()

	fd := int(file.Fd())

	// SO_ORIGINAL_DST constant for Linux
	const SO_ORIGINAL_DST = 80
	const SOL_IP = 0
	const SOL_IPV6 = 41

	// Get socket address to determine if IPv4 or IPv6
	sockAddr, err := syscall.Getsockname(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to get sockname: %w", err)
	}

	var addr *net.UDPAddr

	// Check if IPv4 or IPv6 based on socket address
	switch sockAddr := sockAddr.(type) {
	case *syscall.SockaddrInet4:
		// IPv4 original destination
		buf := make([]byte, 16)
		optlen := uint32(len(buf))

		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			uintptr(fd),
			uintptr(SOL_IP),
			uintptr(SO_ORIGINAL_DST),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&optlen)),
			0,
		)

		if errno != 0 {
			// For UDP with DNAT, SO_ORIGINAL_DST might not work
			// Return error so caller can try alternative methods
			return nil, fmt.Errorf("SO_ORIGINAL_DST not available for UDP (IPv4): %v - consider using TPROXY mode for UDP", errno)
		}

		// Parse the result: struct sockaddr_in format
		port := binary.BigEndian.Uint16(buf[2:4])
		ip := net.IP(buf[4:8])

		addr = &net.UDPAddr{
			IP:   ip,
			Port: int(port),
		}

	case *syscall.SockaddrInet6:
		// IPv6 original destination
		buf := make([]byte, 28)
		optlen := uint32(len(buf))

		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			uintptr(fd),
			uintptr(SOL_IPV6),
			uintptr(SO_ORIGINAL_DST),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&optlen)),
			0,
		)

		if errno != 0 {
			return nil, fmt.Errorf("SO_ORIGINAL_DST not available for UDP (IPv6): %v - consider using TPROXY mode for UDP", errno)
		}

		// Parse the result: struct sockaddr_in6 format
		port := binary.BigEndian.Uint16(buf[2:4])
		ip := net.IP(buf[8:24])

		addr = &net.UDPAddr{
			IP:   ip,
			Port: int(port),
		}

	default:
		return nil, fmt.Errorf("unsupported socket address type: %T", sockAddr)
	}

	return addr, nil
}

// resolveDestination resolves a hostname to an IP address
// If the input is already an IP address, it returns it unchanged
func resolveDestination(host string, port int) (*net.TCPAddr, error) {
	// Check if host is already an IP address
	if ip := net.ParseIP(host); ip != nil {
		log.Debugf("[TRANSPARENT] Host is already an IP: %s", host)
		return &net.TCPAddr{
			IP:   ip,
			Port: port,
		}, nil
	}

	// Resolve hostname to IP
	log.Debugf("[TRANSPARENT] Resolving hostname %s to IP address", host)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resolver := &net.Resolver{}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve hostname %s: %w", host, err)
	}

	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses found for hostname %s", host)
	}

	// Prefer IPv4, but use IPv6 if IPv4 is not available
	var resolvedIP net.IP
	for _, addr := range addrs {
		if ipv4 := addr.IP.To4(); ipv4 != nil {
			resolvedIP = ipv4
			log.Debugf("[TRANSPARENT] Resolved %s to IPv4: %s", host, resolvedIP)
			break
		}
	}

	if resolvedIP == nil {
		// Use IPv6 if no IPv4 found
		resolvedIP = addrs[0].IP
		log.Debugf("[TRANSPARENT] Resolved %s to IPv6: %s", host, resolvedIP)
	}

	return &net.TCPAddr{
		IP:   resolvedIP,
		Port: port,
	}, nil
}

// resolveDestinationFromAddr attempts to resolve a TCPAddr if it contains a hostname
// This is useful when SO_ORIGINAL_DST might return a hostname instead of IP
func resolveDestinationFromAddr(addr *net.TCPAddr) (*net.TCPAddr, error) {
	// If IP is already set, return as-is
	if addr.IP != nil && len(addr.IP) > 0 {
		return addr, nil
	}

	// If we have a hostname in the zone, try to resolve it
	// This is a fallback - typically TCPAddr should have IP set
	// But if it doesn't, we might need to resolve from a string representation
	return nil, errors.New("TCPAddr does not have IP set and cannot resolve")
}

// extractDestinationFromData extracts the destination host from TLS SNI or HTTP Host header
// This is used when SO_ORIGINAL_DST is not available (e.g., WinDivert scenarios)
// Returns hostname and port, which should then be resolved using resolveDestination()
func extractDestinationFromData(data []byte, portHint int) (string, int) {
	if len(data) < 5 {
		return "", 0
	}

	// Check if this is a TLS handshake (starts with 0x16 for handshake, 0x03 for TLS version)
	if len(data) >= 5 && data[0] == 0x16 && data[1] == 0x03 {
		// This is a TLS ClientHello, try to extract SNI
		host := extractSNIFromTLS(data)
		if host != "" {
			port := 443
			if portHint > 0 {
				port = portHint
			}
			log.Debugf("[TRANSPARENT] Extracted SNI from TLS handshake: %s:%d", host, port)
			return host, port
		}
	}

	// Check if this is HTTP (starts with HTTP method)
	dataStr := string(data)
	if len(dataStr) > 4 && (dataStr[:3] == "GET" || dataStr[:4] == "POST" || dataStr[:4] == "HEAD" ||
		dataStr[:4] == "PUT " || dataStr[:5] == "PATCH" || dataStr[:6] == "DELETE" || dataStr[:7] == "OPTIONS") {
		// This is HTTP, extract Host header
		host := extractHostFromHTTP(dataStr)
		if host != "" {
			port := 80
			if portHint > 0 {
				port = portHint
			}
			log.Debugf("[TRANSPARENT] Extracted Host from HTTP header: %s:%d", host, port)
			return host, port
		}
	}

	return "", 0
}

// extractSNIFromTLS extracts Server Name Indication from TLS ClientHello
func extractSNIFromTLS(data []byte) string {
	// TLS ClientHello structure:
	// [0] = 0x16 (handshake)
	// [1-2] = version (0x03XX)
	// [3-4] = length
	// [5] = 0x01 (ClientHello)
	// Then follows the handshake message

	if len(data) < 43 {
		return ""
	}

	// Skip to the handshake message
	// After the record header (5 bytes), we have the handshake message
	// Skip handshake type (1), length (3), version (2), random (32)
	// Then we have session ID length (1) + session ID
	offset := 5 + 1 + 3 + 2 + 32 // record header + type + length + version + random

	if offset >= len(data) {
		return ""
	}

	// Session ID length
	sessionIDLen := int(data[offset])
	offset += 1 + sessionIDLen

	if offset >= len(data) {
		return ""
	}

	// Cipher suites length (2 bytes)
	if offset+2 > len(data) {
		return ""
	}
	cipherSuitesLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2 + cipherSuitesLen

	if offset >= len(data) {
		return ""
	}

	// Compression methods length (1 byte)
	compressionMethodsLen := int(data[offset])
	offset += 1 + compressionMethodsLen

	if offset >= len(data) {
		return ""
	}

	// Extensions length (2 bytes)
	if offset+2 > len(data) {
		return ""
	}
	extensionsLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2

	// Parse extensions
	extensionsEnd := offset + extensionsLen
	for offset < extensionsEnd && offset+4 <= len(data) {
		// Extension type (2 bytes)
		extType := int(data[offset])<<8 | int(data[offset+1])
		offset += 2

		// Extension length (2 bytes)
		if offset+2 > len(data) {
			break
		}
		extLen := int(data[offset])<<8 | int(data[offset+1])
		offset += 2

		// Extension type 0x0000 is server_name (SNI)
		if extType == 0x0000 && extLen > 5 && offset+extLen <= len(data) {
			// SNI extension structure:
			// [0-1] = server name list length (2 bytes)
			// [2] = name type (0x00 = host_name)
			// [3-4] = name length (2 bytes)
			// [5+] = name
			if offset+5 <= len(data) && data[offset+2] == 0x00 { // host_name
				if offset+5 <= len(data) {
					nameLen := int(data[offset+3])<<8 | int(data[offset+4])
					if offset+5+nameLen <= len(data) {
						name := string(data[offset+5 : offset+5+nameLen])
						return name
					}
				}
			}
		}

		// Move to next extension
		if offset+extLen > len(data) {
			break
		}
		offset += extLen
	}

	return ""
}

// extractHostFromHTTP extracts Host header from HTTP request
func extractHostFromHTTP(data string) string {
	// Look for "Host: " in the headers
	hostPrefixes := []string{"\r\nHost: ", "\r\nhost: ", "\r\nHOST: ", "\nHost: ", "\nhost: ", "\nHOST: "}

	for _, prefix := range hostPrefixes {
		hostIdx := -1
		for i := 0; i < len(data)-len(prefix)+1; i++ {
			if i+len(prefix) <= len(data) {
				substr := data[i : i+len(prefix)]
				if substr == prefix {
					hostIdx = i + len(prefix)
					break
				}
			}
		}

		if hostIdx > 0 {
			// Extract host value (until \r, \n, or space)
			hostEnd := hostIdx
			for hostEnd < len(data) && data[hostEnd] != '\r' && data[hostEnd] != '\n' && data[hostEnd] != ' ' {
				hostEnd++
			}

			if hostEnd > hostIdx {
				host := data[hostIdx:hostEnd]
				// Remove port if present
				for i := 0; i < len(host); i++ {
					if host[i] == ':' {
						host = host[:i]
						break
					}
				}
				return host
			}
		}
	}

	return ""
}

// extractIPFromConn extracts IP address from net.Addr
func extractIPFromConn(addr net.Addr) net.IP {
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		return tcpAddr.IP
	}
	// Try to parse from string
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return net.ParseIP(host)
	}
	return nil
}

// GetDeviceIDFromContext extracts device_id from context
func GetDeviceIDFromContext(ctx context.Context) (string, bool) {
	deviceID, ok := ctx.Value(DeviceIDContextKey{}).(string)
	return deviceID, ok
}

// TransparentProxyHandler handles transparent proxy connections
type TransparentProxyHandler struct {
	proxy        *Proxy
	originalDst  OriginalDestination
	tunnelServer interface{} // Will store *tunnelServer.TunnelServer reference for IP authentication
}

// NewTransparentProxyHandler creates a new transparent proxy handler
func NewTransparentProxyHandler(proxy *Proxy) *TransparentProxyHandler {
	return &TransparentProxyHandler{
		proxy:       proxy,
		originalDst: &LinuxOriginalDestination{},
	}
}

// DeviceIDContextKey is the key for storing device_id in context
type DeviceIDContextKey struct{}

// extractDeviceIDFromTCPOptions extracts device_id from TCP options in SYN packet
// This is called when a new connection arrives to check for device_id in TCP options
// TCP option format: [kind=0xFD][length][device_id string]
// Note: This requires raw socket access which may not be available in all environments
func extractDeviceIDFromTCPOptions(conn net.Conn) (string, bool) {
	// Try to get file descriptor for raw socket access
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return "", false
	}

	file, err := tcpConn.File()
	if err != nil {
		log.Debugf("[TRANSPARENT] Cannot get file descriptor for TCP options extraction: %v", err)
		return "", false
	}
	defer file.Close()

	// On Linux, we can use getsockopt with TCP_INFO or raw socket to get TCP options
	// fd := int(file.Fd()) // Would be used for raw socket access
	// However, standard Go net package doesn't expose TCP options directly
	// For now, we'll rely on the connection notification mechanism (CONNECTION_START)
	// and flow mapping. TCP options extraction would require raw socket access.

	// TODO: Implement raw socket-based TCP options extraction for Linux
	// This would involve:
	// 1. Creating a raw socket with IPPROTO_TCP
	// 2. Capturing the SYN packet
	// 3. Parsing TCP options to find option kind 0xFD
	// 4. Extracting device_id string

	log.Debugf("[TRANSPARENT] TCP options extraction not yet implemented (requires raw socket access)")
	return "", false
}

// HandleConnection handles a transparent proxy connection
func (h *TransparentProxyHandler) HandleConnection(ctx context.Context, conn net.Conn) error {
	defer func() {
		// Unregister connection when it closes
		if clientIP := extractIPFromConn(conn.RemoteAddr()); clientIP != nil {
			var srcPort uint16
			var dstIP net.IP
			var dstPort uint16

			if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				srcPort = uint16(tcpAddr.Port)
			}
			if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
				dstIP = tcpAddr.IP
				dstPort = uint16(tcpAddr.Port)
			}

			if unregisterer, ok := h.tunnelServer.(interface {
				UnregisterConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16)
			}); ok {
				unregisterer.UnregisterConnection(clientIP, srcPort, dstIP, dstPort)
			}
		}
		conn.Close()
	}()

	// Log connection received
	log.Infof("[TRANSPARENT] Connection received from %s to %s", conn.RemoteAddr(), conn.LocalAddr())

	// Check if source IP is authenticated (if tunnel server is available)
	if h.tunnelServer != nil {
		// Extract client IP
		var clientIP net.IP
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			clientIP = tcpAddr.IP
		} else {
			// Try to parse from string
			host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
			if err == nil {
				clientIP = net.ParseIP(host)
			}
		}

		if clientIP != nil {
			// Extract connection details for device identification
			var srcPort uint16
			var dstIP net.IP
			var dstPort uint16

			if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				srcPort = uint16(tcpAddr.Port)
			}
			if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
				dstIP = tcpAddr.IP
				dstPort = uint16(tcpAddr.Port)
			}

			// Try to extract device_id from TCP options (custom wrapping in SYN packet)
			// This is the primary method when device_id is embedded in TCP options
			deviceIDFromTCPOpts, foundInTCPOpts := extractDeviceIDFromTCPOptions(conn)
			log.Debugf("[TRANSPARENT] TCP options extraction result: found=%v, device_id=%s (IP: %s:%d -> %s:%d)",
				foundInTCPOpts, deviceIDFromTCPOpts, clientIP.String(), srcPort, dstIP.String(), dstPort)

			if foundInTCPOpts && deviceIDFromTCPOpts != "" {
				log.Infof("[TRANSPARENT] Extracted device_id from TCP options: %s (IP: %s:%d -> %s:%d)",
					deviceIDFromTCPOpts, clientIP.String(), srcPort, dstIP.String(), dstPort)

				// CRITICAL: Register this connection so subsequent packets can be identified
				// This ensures that all packets (not just SYN) can be mapped to the device_id
				if authChecker, ok := h.tunnelServer.(interface {
					RegisterConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, deviceID string)
				}); ok {
					authChecker.RegisterConnection(clientIP, srcPort, dstIP, dstPort, deviceIDFromTCPOpts)
					log.Infof("[TRANSPARENT] Registered connection from TCP options: %s:%d -> %s:%d -> device_id: %s",
						clientIP.String(), srcPort, dstIP.String(), dstPort, deviceIDFromTCPOpts)
				}

				// Store device_id in context for use in proxy handlers
				ctx = context.WithValue(ctx, DeviceIDContextKey{}, deviceIDFromTCPOpts)
				// Continue with connection handling (skip other identification methods)
				goto skipDeviceIdentification
			}

			// TCP options extraction failed - log warning
			log.Warnf("[TRANSPARENT] TCP options extraction failed for %s:%d -> %s:%d (will use fallback methods)",
				clientIP.String(), srcPort, dstIP.String(), dstPort)

			// Use type assertion to call authentication methods
			if authChecker, ok := h.tunnelServer.(interface {
				IsIPAuthenticated(clientIP net.IP) (bool, string)
				GetAllDeviceIDsForIP(clientIP net.IP) []string
				GetDeviceIDForConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) (string, bool)
				GetDeviceIDByUniqueIdentifier(clientIP net.IP, srcPort uint16) (string, bool)
				RegisterConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, deviceID string)
				CleanupPendingConnection(clientIP net.IP, srcPort uint16)
			}); ok {
				// First, check if we already know which device this connection belongs to
				deviceID, found := authChecker.GetDeviceIDForConnection(clientIP, srcPort, dstIP, dstPort)

				if !found {
					// New connection - try to identify device using robust unique identifiers
					log.Debugf("[TRANSPARENT] New connection, trying GetDeviceIDByUniqueIdentifier for %s:%d", clientIP.String(), srcPort)
					deviceID, found = authChecker.GetDeviceIDByUniqueIdentifier(clientIP, srcPort)
					log.Debugf("[TRANSPARENT] GetDeviceIDByUniqueIdentifier result: found=%v, device_id=%s", found, deviceID)

					if !found {
						// Fallback: check if IP is authenticated at all
						authenticated, defaultDeviceID := authChecker.IsIPAuthenticated(clientIP)
						allDeviceIDs := authChecker.GetAllDeviceIDsForIP(clientIP)

						log.Warnf("[TRANSPARENT] Cannot identify device uniquely for %s:%d -> %s:%d. Authenticated=%v, All devices=%v, Default=%s",
							clientIP.String(), srcPort, dstIP.String(), dstPort, authenticated, allDeviceIDs, defaultDeviceID)

						if !authenticated {
							if len(allDeviceIDs) > 0 {
								log.Warnf("[TRANSPARENT] Rejecting connection from IP %s: device_ids %v are no longer valid (connections closed)",
									clientIP.String(), allDeviceIDs)
							} else {
								log.Warnf("[TRANSPARENT] Rejecting connection from unauthenticated IP: %s", clientIP.String())
							}
							return fmt.Errorf("unauthorized: IP %s is not authenticated or all device_ids are no longer valid", clientIP.String())
						}

						// Use fallback device_id (most recently active)
						// Note: This is safe because:
						// 1. connectionMap uses 4-tuple (SrcIP, SrcPort, DstIP, DstPort) as key
						// 2. Each connection has unique source port, so even multiple devices from same IP won't conflict
						// 3. Once registered, subsequent packets will use the registered device_id from connectionMap
						// 4. The fallback is only used for NEW connections that we can't identify
						log.Warnf("[TRANSPARENT] Using fallback device_id for %s:%d -> %s:%d (device: %s, total devices from IP: %d). Note: This connection will be registered with this device_id.",
							clientIP.String(), srcPort, dstIP.String(), dstPort, defaultDeviceID, len(allDeviceIDs))
						deviceID = defaultDeviceID
					}

					// Register this connection with the device_id
					authChecker.RegisterConnection(clientIP, srcPort, dstIP, dstPort, deviceID)

					// Clean up pending connection notification (connection has arrived)
					authChecker.CleanupPendingConnection(clientIP, srcPort)

					// Get all device_ids for this IP for logging
					allDeviceIDs := authChecker.GetAllDeviceIDsForIP(clientIP)
					if len(allDeviceIDs) > 1 {
						log.Infof("[TRANSPARENT] New connection from IP %s:%d -> %s:%d, identified as device_id: %s (total devices from IP: %d)",
							clientIP.String(), srcPort, dstIP.String(), dstPort, deviceID, len(allDeviceIDs))
					} else {
						log.Infof("[TRANSPARENT] New connection from authenticated device_id: %s (IP: %s:%d -> %s:%d)",
							deviceID, clientIP.String(), srcPort, dstIP.String(), dstPort)
					}
				} else {
					// Existing connection - we know which device it belongs to
					log.Debugf("[TRANSPARENT] Existing connection from device_id: %s (IP: %s:%d -> %s:%d)",
						deviceID, clientIP.String(), srcPort, dstIP.String(), dstPort)
				}

				// Store device_id in context for use in proxy handlers
				ctx = context.WithValue(ctx, DeviceIDContextKey{}, deviceID)
			}
		}
	}

skipDeviceIdentification:
	// Get original destination
	originalDst, err := h.originalDst.GetOriginalDestination(conn)
	if err != nil {
		// If SO_ORIGINAL_DST fails, try to extract from first data packet
		log.Infof("[TRANSPARENT] SO_ORIGINAL_DST not available (expected on Windows/WinDivert), will extract from data: %v", err)
		return h.handleConnectionWithPeek(ctx, conn)
	}

	log.Debugf("[TRANSPARENT] Original destination from SO_ORIGINAL_DST: %s", originalDst)

	// For HTTPS, we need to peek at the TLS ClientHello to extract SNI (hostname)
	// This is needed for certificate generation, even though we have the IP from SO_ORIGINAL_DST
	isHTTPS := originalDst.Port == 443 || originalDst.Port == 8443

	if isHTTPS {
		// Peek at first bytes to extract SNI for certificate generation
		// We need hostname for cert, but IP for connection
		return h.handleHTTPSConnectionWithPeek(ctx, conn, originalDst)
	} else {
		// Handle HTTP - can use IP directly
		return h.handleHTTPConnection(ctx, conn, originalDst)
	}
}

// handleConnectionWithPeek handles connection when SO_ORIGINAL_DST is not available
// It peeks at the first data packet to extract destination and resolves it via DNS
func (h *TransparentProxyHandler) handleConnectionWithPeek(ctx context.Context, conn net.Conn) error {
	// Log that we're using peek method
	log.Infof("[TRANSPARENT] Using peek method to extract destination from connection data")

	// Try to read more data if initial read doesn't give us enough
	// TLS ClientHello can be fragmented across multiple packets
	peekBuf := make([]byte, 8192) // Increased buffer size
	totalRead := 0

	// First read with timeout
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(peekBuf[totalRead:])
	conn.SetReadDeadline(time.Time{}) // Clear deadline

	if err != nil {
		log.Errorf("[TRANSPARENT] Failed to read initial data: %v", err)
		return fmt.Errorf("failed to read initial data: %w", err)
	}

	if n == 0 {
		log.Errorf("[TRANSPARENT] No data received from client")
		return errors.New("no data received from client")
	}

	totalRead = n
	log.Infof("[TRANSPARENT] Read %d bytes from client", totalRead)
	if totalRead >= 10 {
		log.Infof("[TRANSPARENT] First 10 bytes: %x", peekBuf[:10])
	} else {
		log.Infof("[TRANSPARENT] First %d bytes: %x", totalRead, peekBuf[:totalRead])
	}

	// If this looks like TLS but we don't have enough data, try reading more
	// TLS record header is 5 bytes, check if we have complete record
	if totalRead >= 5 && peekBuf[0] == 0x16 && peekBuf[1] == 0x03 {
		// TLS handshake detected
		recordLen := int(peekBuf[3])<<8 | int(peekBuf[4])
		expectedLen := 5 + recordLen

		if totalRead < expectedLen && totalRead < len(peekBuf) {
			// Try to read more data to get complete TLS record
			log.Debugf("[TRANSPARENT] TLS record incomplete (%d/%d bytes), reading more...", totalRead, expectedLen)
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			additionalRead, err := conn.Read(peekBuf[totalRead:])
			conn.SetReadDeadline(time.Time{})

			if err == nil && additionalRead > 0 {
				totalRead += additionalRead
				log.Infof("[TRANSPARENT] Read additional %d bytes, total: %d", additionalRead, totalRead)
			}
		}
	}

	// Get local port as hint
	localAddr := conn.LocalAddr()
	portHint := 0
	if tcpAddr, ok := localAddr.(*net.TCPAddr); ok {
		portHint = tcpAddr.Port
		log.Infof("[TRANSPARENT] Local port hint: %d", portHint)
	}

	// Extract destination hostname from data (TLS SNI or HTTP Host header)
	host, port := extractDestinationFromData(peekBuf[:totalRead], portHint)
	if host == "" {
		firstBytesLen := 100
		if totalRead < firstBytesLen {
			firstBytesLen = totalRead
		}
		log.Errorf("[TRANSPARENT] Could not extract destination from connection data (first %d bytes: %x)", totalRead, peekBuf[:firstBytesLen])

		// Fallback: Try to use the connection's local address as a hint
		// This is a last resort - we can't properly proxy without knowing the destination
		// But we can try to use IP-based connection
		log.Warnf("[TRANSPARENT] Falling back to IP-based connection (may not work correctly)")
		return h.handleConnectionWithIPFallback(ctx, conn, peekBuf[:totalRead], portHint)
	}

	log.Infof("[TRANSPARENT] Extracted destination hostname: %s:%d", host, port)

	// Resolve hostname to IP address using DNS
	originalDst, err := resolveDestination(host, port)
	if err != nil {
		return fmt.Errorf("failed to resolve destination %s:%d: %w", host, port, err)
	}

	log.Debugf("[TRANSPARENT] Resolved %s:%d to IP: %s", host, port, originalDst.IP)

	// Determine if HTTPS
	isHTTPS := (peekBuf[0] == 0x16 && peekBuf[1] == 0x03) || port == 443 || port == 8443

	// Create a tee reader to forward the peeked data
	peekedData := peekBuf[:totalRead]
	remainingReader := io.MultiReader(bytes.NewReader(peekedData), conn)

	if isHTTPS {
		// For HTTPS, we need to handle TLS interception
		// The peeked data is the ClientHello, so we'll need to handle it specially
		// We use the hostname for certificate generation, but IP for connection
		return h.handleHTTPSConnectionWithData(ctx, conn, host, originalDst, peekedData)
	} else {
		// For HTTP, create a request from the peeked data and remaining connection
		return h.handleHTTPConnectionWithReader(ctx, remainingReader, host, originalDst)
	}
}

// handleConnectionWithIPFallback handles connection when destination extraction fails
// This is a fallback that tries to use IP-based connection (may not work for HTTPS)
func (h *TransparentProxyHandler) handleConnectionWithIPFallback(ctx context.Context, conn net.Conn, peekBuf []byte, portHint int) error {
	log.Warnf("[TRANSPARENT] Using IP fallback - connection may not work correctly")

	// Try to determine if this is HTTPS based on port
	isHTTPS := portHint == 443 || portHint == 8443

	if isHTTPS {
		// For HTTPS, we need SNI for certificate generation
		// Without SNI, we can't generate proper certificates
		log.Errorf("[TRANSPARENT] Cannot handle HTTPS without SNI - connection will fail")
		return errors.New("cannot extract SNI from TLS ClientHello")
	} else {
		// For HTTP, try to extract from Host header
		// Read more data to get complete HTTP request
		buf := make([]byte, 8192)
		totalRead := len(peekBuf)
		copy(buf, peekBuf)

		if totalRead < len(buf) {
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf[totalRead:])
			conn.SetReadDeadline(time.Time{})

			if err == nil && n > 0 {
				totalRead += n
			}
		}

		host := extractHostFromHTTP(string(buf[:totalRead]))
		if host == "" {
			return errors.New("could not extract destination from HTTP Host header")
		}

		port := 80
		if portHint > 0 {
			port = portHint
		}

		originalDst, err := resolveDestination(host, port)
		if err != nil {
			return fmt.Errorf("failed to resolve destination %s:%d: %w", host, port, err)
		}

		return h.handleHTTPConnectionWithReader(ctx, io.MultiReader(bytes.NewReader(buf[:totalRead]), conn), host, originalDst)
	}
}

// handleHTTPSConnectionWithPeek handles HTTPS connection when we have SO_ORIGINAL_DST
// but need to peek at ClientHello to extract SNI for certificate generation
func (h *TransparentProxyHandler) handleHTTPSConnectionWithPeek(ctx context.Context, clientConn net.Conn, originalDst *net.TCPAddr) error {
	// Peek at the first bytes to extract SNI (hostname) for certificate generation
	peekBuf := make([]byte, 8192)
	clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := clientConn.Read(peekBuf)
	clientConn.SetReadDeadline(time.Time{}) // Clear deadline

	if err != nil {
		return fmt.Errorf("failed to read initial data: %w", err)
	}

	if n == 0 {
		return errors.New("no data received from client")
	}

	// Extract hostname from TLS SNI
	host := extractSNIFromTLS(peekBuf[:n])
	if host == "" {
		// If SNI extraction fails, try to use reverse DNS lookup or use IP
		// For now, we'll try to use the IP and let certificate generation handle it
		host = originalDst.IP.String()
		log.Debugf("[TRANSPARENT] Could not extract SNI, using IP: %s", host)
	} else {
		log.Debugf("[TRANSPARENT] Extracted SNI from TLS: %s", host)
	}

	// Use the extracted hostname for certificate generation, but IP for connection
	return h.handleHTTPSConnectionWithData(ctx, clientConn, host, originalDst, peekBuf[:n])
}

// handleHTTPSConnection handles HTTPS connection with TLS interception (deprecated - use handleHTTPSConnectionWithPeek)
// This is kept for reference but should not be used directly
func (h *TransparentProxyHandler) handleHTTPSConnection(ctx context.Context, clientConn net.Conn, originalDst *net.TCPAddr) error {
	// This method is deprecated - always use handleHTTPSConnectionWithPeek to extract SNI
	return h.handleHTTPSConnectionWithPeek(ctx, clientConn, originalDst)
}

// handleHTTPSConnectionWithData handles HTTPS connection when we've already peeked the ClientHello
// host is the hostname (for certificate generation), resolvedDst is the resolved IP address
func (h *TransparentProxyHandler) handleHTTPSConnectionWithData(ctx context.Context, clientConn net.Conn, host string, resolvedDst *net.TCPAddr, clientHello []byte) error {
	// Get device_id from context (set during authentication check)
	deviceID, _ := GetDeviceIDFromContext(ctx)

	// Create context for this connection - wrap the client connection
	wrapClient := &wrapClientConn{
		Conn:  clientConn,
		proxy: h.proxy,
	}
	connCtx := newConnContext(wrapClient, h.proxy)
	wrapClient.connCtx = connCtx

	// Store device_id in ConnContext for use in Request handler
	connCtx.DeviceID = deviceID

	// Create pipe connections (similar to CONNECT method)
	// Use IP in Host field for connection (initServerTcpConn uses pipeConn.host)
	// The hostname will be extracted from SNI for certificate generation
	req := &http.Request{
		Method:     "CONNECT",
		Host:       resolvedDst.String(), // Use IP:port for connection
		RemoteAddr: clientConn.RemoteAddr().String(),
	}
	req = req.WithContext(context.WithValue(ctx, connContextKey, connCtx))
	pipeClientConn, pipeServerConn := newPipes(req)

	// Store pipeClientConn in context for WebSocket handling
	connCtx.pipeClientConn = pipeClientConn

	// Initialize server TCP connection - this will connect to the IP using pipeConn.host
	if err := pipeServerConn.connContext.initServerTcpConn(req); err != nil {
		pipeClientConn.Close()
		pipeServerConn.Close()
		return fmt.Errorf("failed to initialize server connection: %w", err)
	}

	// Override Address to hostname for certificate generation
	// The connection is already established to the IP, but we need hostname for cert
	pipeServerConn.connContext.ServerConn.Address = fmt.Sprintf("%s:%d", host, resolvedDst.Port)

	// Start interception - this will peek at pipeServerConn and detect TLS
	// The ClientHello will be read naturally through the pipe when we transfer
	go h.proxy.interceptor.intercept(pipeServerConn)

	// Create a connection wrapper that includes the peeked ClientHello
	// We need to prepend the ClientHello, then continue reading from clientConn
	clientConnWithPeek := &connWithPeek{
		conn:       clientConn,
		peeked:     clientHello,
		peekedRead: false,
	}

	// Transfer traffic bidirectionally
	// clientConnWithPeek -> pipeClientConn (sends ClientHello + subsequent data)
	// pipeClientConn -> clientConnWithPeek (receives TLS responses)
	// The pipeServerConn is handled by the TLS server which forwards to the real server
	transfer(log.WithField("in", "TransparentProxyHandler.handleHTTPSConnectionWithData"), pipeClientConn, clientConnWithPeek)
	return nil
}

// connWithPeek is a wrapper that prepends peeked data to a connection
type connWithPeek struct {
	conn       net.Conn
	peeked     []byte
	peekedRead bool
	mu         sync.Mutex
}

func (c *connWithPeek) Read(b []byte) (n int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.peekedRead && len(c.peeked) > 0 {
		// First read: return peeked data
		n = copy(b, c.peeked)
		if n < len(c.peeked) {
			c.peeked = c.peeked[n:]
		} else {
			c.peeked = nil
			c.peekedRead = true
		}
		return n, nil
	}

	// Subsequent reads: read from actual connection
	return c.conn.Read(b)
}

func (c *connWithPeek) Write(b []byte) (n int, err error) {
	return c.conn.Write(b)
}

func (c *connWithPeek) Close() error {
	return c.conn.Close()
}

func (c *connWithPeek) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *connWithPeek) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *connWithPeek) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *connWithPeek) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *connWithPeek) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// handleHTTPConnection handles HTTP connection in transparent mode
func (h *TransparentProxyHandler) handleHTTPConnection(ctx context.Context, clientConn net.Conn, originalDst *net.TCPAddr) error {
	// For HTTP in transparent mode, we need to:
	// 1. Read the HTTP request
	// 2. Forward it to the server
	// 3. Apply addons to modify request/response
	// 4. Forward response back

	// If clientConn is nil, we're being called from handleHTTPConnectionWithReader
	// and should not proceed (the reader-based handler will handle it)
	if clientConn == nil {
		return errors.New("client connection is nil")
	}

	// Create a buffered connection to read the request
	bufConn := bufio.NewReader(clientConn)

	// Read the HTTP request
	req, err := http.ReadRequest(bufConn)
	if err != nil {
		return fmt.Errorf("failed to read HTTP request: %w", err)
	}

	// Update the request URL to use the original destination
	req.URL.Scheme = "http"
	req.URL.Host = originalDst.String()
	req.Host = originalDst.String()

	// Get device_id from context (set during authentication check)
	deviceID, _ := GetDeviceIDFromContext(ctx)

	// Create context for this connection
	connCtx := newConnContext(&wrapClientConn{
		Conn:  clientConn,
		proxy: h.proxy,
	}, h.proxy)

	// Store device_id in ConnContext for use in Request handler
	connCtx.DeviceID = deviceID

	// Set request context
	req = req.WithContext(context.WithValue(req.Context(), connContextKey, connCtx))

	// Initialize server connection
	connCtx.initHttpServerConn()

	// Create flow
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = connCtx
	defer f.finish()

	// Trigger addon events
	for _, addon := range h.proxy.Addons {
		addon.Requestheaders(f)
		if f.Response != nil {
			// Addon blocked/modified the request
			return h.writeResponse(clientConn, f.Response)
		}
	}

	// Read request body if not streaming
	var reqBody io.Reader = req.Body
	if !f.Stream {
		reqBuf, r, err := readerToBuffer(req.Body, h.proxy.Opts.StreamLargeBodies)
		reqBody = r
		if err != nil {
			return fmt.Errorf("failed to read request body: %w", err)
		}

		if reqBuf == nil {
			f.Stream = true
		} else {
			f.Request.Body = reqBuf
			for _, addon := range h.proxy.Addons {
				addon.Request(f)
				if f.Response != nil {
					return h.writeResponse(clientConn, f.Response)
				}
			}
			reqBody = bytes.NewReader(f.Request.Body)
		}
	}

	for _, addon := range h.proxy.Addons {
		reqBody = addon.StreamRequestModifier(f, reqBody)
	}

	// Forward request to server
	proxyReq, err := http.NewRequest(f.Request.Method, f.Request.URL.String(), reqBody)
	if err != nil {
		return fmt.Errorf("failed to create proxy request: %w", err)
	}

	for key, value := range f.Request.Header {
		for _, v := range value {
			proxyReq.Header.Add(key, v)
		}
	}

	proxyRes, err := connCtx.ServerConn.client.Do(proxyReq)
	if err != nil {
		return fmt.Errorf("failed to forward request: %w", err)
	}
	defer proxyRes.Body.Close()

	f.Response = &Response{
		StatusCode: proxyRes.StatusCode,
		Header:     proxyRes.Header,
		close:      proxyRes.Close,
	}

	// Trigger response headers event
	for _, addon := range h.proxy.Addons {
		addon.Responseheaders(f)
		if f.Response.Body != nil {
			return h.writeResponse(clientConn, f.Response)
		}
	}

	// Read response body
	var resBody io.Reader = proxyRes.Body
	if !f.Stream {
		resBuf, r, err := readerToBuffer(proxyRes.Body, h.proxy.Opts.StreamLargeBodies)
		resBody = r
		if err != nil {
			return fmt.Errorf("failed to read response body: %w", err)
		}

		if resBuf == nil {
			f.Stream = true
		} else {
			f.Response.Body = resBuf
			for _, addon := range h.proxy.Addons {
				addon.Response(f)
			}
		}
	}

	for _, addon := range h.proxy.Addons {
		resBody = addon.StreamResponseModifier(f, resBody)
	}

	// Write response to client
	return h.writeResponseWithBody(clientConn, f.Response, resBody)
}

// handleHTTPConnectionWithReader handles HTTP connection with a custom reader
// This is used when we've already peeked the first bytes from the connection
func (h *TransparentProxyHandler) handleHTTPConnectionWithReader(ctx context.Context, reader io.Reader, host string, resolvedDst *net.TCPAddr) error {
	// Parse HTTP request from reader
	bufReader := bufio.NewReader(reader)
	req, err := http.ReadRequest(bufReader)
	if err != nil {
		return fmt.Errorf("failed to read HTTP request: %w", err)
	}

	// Update request URL using hostname (for proper Host header)
	req.URL.Scheme = "http"
	req.URL.Host = fmt.Sprintf("%s:%d", host, resolvedDst.Port)
	req.Host = fmt.Sprintf("%s:%d", host, resolvedDst.Port)

	// Create context for this connection
	// We need to create a connection wrapper for the reader
	// Since we don't have the original connection, we'll create a mock one
	// This is a limitation - we need the original connection to write back
	// For now, we'll need to refactor to pass the connection through

	// TODO: Refactor to properly handle the connection when we've peeked data
	// For now, this is a placeholder - the actual implementation should
	// use a connection wrapper that can read from the reader and write to the original connection

	return fmt.Errorf("handleHTTPConnectionWithReader: not fully implemented - need connection reference")
}

// writeResponse writes HTTP response to client
func (h *TransparentProxyHandler) writeResponse(clientConn net.Conn, resp *Response) error {
	statusLine := fmt.Sprintf("HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	clientConn.Write([]byte(statusLine))

	for key, values := range resp.Header {
		for _, value := range values {
			clientConn.Write([]byte(fmt.Sprintf("%s: %s\r\n", key, value)))
		}
	}
	clientConn.Write([]byte("\r\n"))

	if resp.Body != nil && len(resp.Body) > 0 {
		clientConn.Write(resp.Body)
	}

	return nil
}

// writeResponseWithBody writes HTTP response with body reader
func (h *TransparentProxyHandler) writeResponseWithBody(clientConn net.Conn, resp *Response, body io.Reader) error {
	statusLine := fmt.Sprintf("HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	clientConn.Write([]byte(statusLine))

	for key, values := range resp.Header {
		for _, value := range values {
			clientConn.Write([]byte(fmt.Sprintf("%s: %s\r\n", key, value)))
		}
	}
	clientConn.Write([]byte("\r\n"))

	if body != nil {
		_, err := io.Copy(clientConn, body)
		if err != nil {
			return fmt.Errorf("failed to write response body: %w", err)
		}
	}

	return nil
}

// HandleUDPPackets handles UDP packets for HTTP/3 (QUIC) traffic
// UDP is connectionless, so we handle each packet individually
func (h *TransparentProxyHandler) HandleUDPPackets(ctx context.Context, udpConn *net.UDPConn) error {
	buffer := make([]byte, 65535) // Maximum UDP packet size

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			// Read UDP packet
			n, clientAddr, err := udpConn.ReadFromUDP(buffer)
			if err != nil {
				// Check if connection is closed
				if errors.Is(err, net.ErrClosed) {
					return nil
				}
				log.Debugf("[TRANSPARENT] Failed to read UDP packet: %v", err)
				continue
			}

			if n == 0 {
				continue
			}

			// Handle each packet in a goroutine
			packetData := make([]byte, n)
			copy(packetData, buffer[:n])

			go func(data []byte, addr *net.UDPAddr) {
				if err := h.handleUDPPacket(ctx, udpConn, data, addr); err != nil {
					log.Debugf("[TRANSPARENT] UDP packet handling error: %v", err)
				}
			}(packetData, clientAddr)
		}
	}
}

// handleUDPPacket handles a single UDP packet
func (h *TransparentProxyHandler) handleUDPPacket(ctx context.Context, udpConn *net.UDPConn, data []byte, clientAddr *net.UDPAddr) error {
	// Try to get original destination using socket options
	// Note: For UDP with iptables DNAT, SO_ORIGINAL_DST might not work reliably
	// since UDP is connectionless and the socket option applies to the listening socket,
	// not per-packet. For better support, use iptables TPROXY mode for UDP.
	originalDst, err := h.originalDst.GetOriginalDestinationUDP(udpConn, clientAddr)
	if err != nil {
		// SO_ORIGINAL_DST doesn't work well for UDP with DNAT
		// For now, we'll attempt a workaround: since all UDP traffic is redirected to port 443,
		// and QUIC typically uses port 443, we can try to forward to common QUIC destinations
		// However, without the original destination IP, we can't reliably forward
		log.Debugf("[TRANSPARENT] Could not get original destination from socket: %v", err)
		log.Debugf("[TRANSPARENT] UDP packet from %s, size: %d bytes", clientAddr, len(data))

		// Check if this looks like a QUIC packet
		// QUIC long header: first bit is 1 (0x80-0xFF)
		// QUIC short header: first bit is 0, but has connection ID
		isQUIC := false
		if len(data) > 0 {
			// QUIC long header has first bit set
			if data[0]&0x80 != 0 {
				isQUIC = true
			} else if len(data) >= 4 {
				// Short header might have connection ID, but harder to detect
				// For now, if it's on port 443 and not obviously something else, assume QUIC
				if udpConn.LocalAddr() != nil {
					if addr, ok := udpConn.LocalAddr().(*net.UDPAddr); ok && addr.Port == 443 {
						isQUIC = true
					}
				}
			}
		}

		if isQUIC {
			log.Warnf("[TRANSPARENT] QUIC packet detected but original destination unavailable. " +
				"UDP forwarding requires iptables TPROXY mode instead of DNAT. " +
				"Consider updating iptables rules to use TPROXY for UDP.")
			// Without original destination, we can't forward the packet
			// Return error but don't crash - just log it
			return fmt.Errorf("cannot forward UDP/QUIC packet: original destination unavailable with DNAT mode")
		}

		return fmt.Errorf("failed to get original destination: %w", err)
	}

	log.Debugf("[TRANSPARENT] UDP packet from %s to original destination %s, size: %d bytes", clientAddr, originalDst, len(data))

	// Forward packet to original destination
	return h.forwardUDPPacket(udpConn, data, clientAddr, originalDst)
}

// forwardUDPPacket forwards a UDP packet to the original destination
func (h *TransparentProxyHandler) forwardUDPPacket(udpConn *net.UDPConn, data []byte, clientAddr *net.UDPAddr, originalDst *net.UDPAddr) error {
	// Create a connection to the original destination
	serverConn, err := net.DialUDP("udp", nil, originalDst)
	if err != nil {
		return fmt.Errorf("failed to dial original destination %s: %w", originalDst, err)
	}
	defer serverConn.Close()

	// Send packet to original destination
	_, err = serverConn.Write(data)
	if err != nil {
		return fmt.Errorf("failed to forward packet to %s: %w", originalDst, err)
	}

	// Read response from server (with timeout)
	serverConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	responseBuffer := make([]byte, 65535)
	n, err := serverConn.Read(responseBuffer)
	if err != nil {
		// Timeout is acceptable for UDP (no response might be normal)
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			log.Debugf("[TRANSPARENT] No response from %s (timeout)", originalDst)
			return nil
		}
		return fmt.Errorf("failed to read response from %s: %w", originalDst, err)
	}

	// Forward response back to client
	_, err = udpConn.WriteToUDP(responseBuffer[:n], clientAddr)
	if err != nil {
		return fmt.Errorf("failed to send response to client %s: %w", clientAddr, err)
	}

	log.Debugf("[TRANSPARENT] Forwarded UDP packet: %d bytes from %s to %s, %d bytes response", len(data), clientAddr, originalDst, n)
	return nil
}
