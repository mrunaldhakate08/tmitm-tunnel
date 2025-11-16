package serverConfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// DeviceConnection represents an authenticated device connection
type DeviceConnection struct {
	DeviceID        string
	Conn            net.Conn
	TLSConn         *tls.Conn
	IsAuthenticated bool
	LastActivity    time.Time       // Timestamp of last activity (authentication or connection)
	TunnelSrcPort   uint16          // Source port of the TLS tunnel connection (unique per device)
	SourcePorts     map[uint16]bool // Track source ports used by this device for data connections
	InternalIP      string          // Device's internal IP (unique identifier, if provided)
	MACAddress      string          // Device's MAC address (unique identifier, if provided)
	Hostname        string          // Device hostname (optional)
	UniqueID        string          // Computed unique identifier: internal_ip or mac_address or tunnel_port
}

// TunnelFlow represents an active flow from a device
type TunnelFlow struct {
	FlowID       uint32
	DeviceID     string
	TLSConn      *tls.Conn
	OrigDstIP    net.IP
	OrigDstPort  uint16
	ClientIP     net.IP
	ClientPort   uint16
	InputBuffer  *bytes.Buffer // Buffered TCP payload from client
	OutputBuffer *bytes.Buffer // Buffered TCP payload to client
	InputMux     sync.Mutex
	OutputMux    sync.Mutex
	Conn         *TunnelConn // net.Conn wrapper for transparent proxy
	Closed       bool
	CloseMux     sync.Mutex
	// TCP state tracking for response packet reconstruction
	LastSeqNum  uint32 // Last sequence number seen from client (for ACK in response)
	LastAckNum  uint32 // Last ACK number seen from client (for SEQ in response)
	ResponseSeq uint32 // Next sequence number to use in response
	ResponseAck uint32 // Next ACK number to use in response
	TCPState    uint8  // TCP connection state
	// Processing state to prevent duplicate goroutines
	Processing    bool // Flag to track if processing goroutine is already running
	ProcessingMux sync.Mutex
}

// ConnectionTuple represents a TCP connection (4-tuple)
type ConnectionTuple struct {
	SrcIP   string
	SrcPort uint16
	DstIP   string
	DstPort uint16
}

// ConnectionMapEntry stores device_id and timestamp for a connection
type ConnectionMapEntry struct {
	DeviceID  string
	LastSeen  time.Time // Last time this connection was accessed
	CreatedAt time.Time // When this connection was registered
}

// TunnelServer handles TLS connections from devices
type TunnelServer struct {
	listener           net.Listener
	devices            map[string]*DeviceConnection            // device_id -> connection (tracks connection state per device)
	authenticatedIPs   map[string]map[string]bool              // client IP -> set of device_ids (supports multiple devices per IP)
	connectionMap      map[ConnectionTuple]*ConnectionMapEntry // connection tuple -> entry (tracks which device each connection belongs to)
	uniqueIDMap        map[string]string                       // unique_id -> device_id (maps internal_ip/mac/tunnel_port to device_id)
	pendingConnections map[string]string                       // "clientIP:srcPort" -> device_id (connections notified by device but not yet arrived)
	devicesMux         sync.RWMutex
	cleanupStop        chan struct{}  // Channel to stop cleanup goroutine
	cleanupDone        sync.WaitGroup // WaitGroup for cleanup goroutine
	tlsConfig          *tls.Config
	proxy              interface{}            // Will store *proxy.Proxy reference
	flows              map[uint32]*TunnelFlow // flow_id -> flow (legacy, may not be needed)
	flowsMux           sync.RWMutex
}

// Message types
const (
	MsgTypeHello           = 0x01
	MsgTypeACK             = 0x02
	MsgTypeError           = 0x05
	MsgTypeConnectionStart = 0x06 // Device notifies server about a new connection
)

// HelloMessage represents HELLO message from device
type HelloMessage struct {
	MsgType    string `json:"msg_type"`
	DeviceID   string `json:"device_id"`
	InternalIP string `json:"internal_ip,omitempty"` // Device's internal IP (unique identifier)
	MACAddress string `json:"mac_address,omitempty"` // Device's MAC address (unique identifier)
	Hostname   string `json:"hostname,omitempty"`    // Device hostname (optional)
}

// ACKMessage represents ACK response to device
type ACKMessage struct {
	MsgType string `json:"msg_type"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// ConnectionStartMessage represents a notification from device about a new connection
// This allows the server to map source ports to device_id before the connection arrives
type ConnectionStartMessage struct {
	MsgType string `json:"msg_type"`
	SrcPort uint16 `json:"src_port"`         // Source port of the new connection
	DstIP   string `json:"dst_ip"`           // Destination IP (optional)
	DstPort uint16 `json:"dst_port"`         // Destination port
	Domain  string `json:"domain,omitempty"` // Domain name (optional, for HTTPS)
}

// NewTunnelServer creates a new tunnel server
func NewTunnelServer(tlsConfig *tls.Config) *TunnelServer {
	return &TunnelServer{
		devices:            make(map[string]*DeviceConnection),
		authenticatedIPs:   make(map[string]map[string]bool),              // IP -> set of device_ids
		connectionMap:      make(map[ConnectionTuple]*ConnectionMapEntry), // connection tuple -> entry
		uniqueIDMap:        make(map[string]string),                       // unique_id -> device_id
		pendingConnections: make(map[string]string),                       // "clientIP:srcPort" -> device_id
		tlsConfig:          tlsConfig,
		proxy:              nil,
		cleanupStop:        make(chan struct{}),
		flows:              make(map[uint32]*TunnelFlow),
	}
}

// extractClientIP extracts IP address from net.Addr
func extractClientIP(addr net.Addr) net.IP {
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		return tcpAddr.IP
	}
	// Try to parse from string
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip
		}
	}
	return nil
}

// IsIPAuthenticated checks if a client IP has any authenticated device_id
// Returns true if at least one device_id from this IP is still valid
func (ts *TunnelServer) IsIPAuthenticated(clientIP net.IP) (bool, string) {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()

	ipStr := clientIP.String()
	deviceIDs, exists := ts.authenticatedIPs[ipStr]
	if !exists || len(deviceIDs) == 0 {
		return false, ""
	}

	// Check if any device_id from this IP is still valid (connection still exists and authenticated)
	// Return the most recently active device_id (to handle multiple devices on same IP)
	var mostRecentDeviceID string
	var mostRecentTime time.Time
	found := false

	for deviceID := range deviceIDs {
		if deviceConn, ok := ts.devices[deviceID]; ok && deviceConn.IsAuthenticated {
			// Found a valid device_id from this IP
			if !found || deviceConn.LastActivity.After(mostRecentTime) {
				mostRecentDeviceID = deviceID
				mostRecentTime = deviceConn.LastActivity
				found = true
			}
		}
	}

	if found {
		return true, mostRecentDeviceID
	}

	// No valid device_ids found for this IP (all connections closed)
	// Note: We don't clean up here to avoid lock issues, cleanup happens in keepAuthConnectionAlive
	return false, ""
}

// GetDeviceIDByUniqueIdentifier identifies device_id using pending connection notifications
// Devices notify the server through TLS tunnel before making connections
func (ts *TunnelServer) GetDeviceIDByUniqueIdentifier(clientIP net.IP, srcPort uint16) (string, bool) {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()

	ipStr := clientIP.String()

	// Strategy 1: Check pending connections (device notified us before making connection)
	// Format: "clientIP:srcPort" -> device_id
	key := fmt.Sprintf("%s:%d", ipStr, srcPort)
	if deviceID, exists := ts.pendingConnections[key]; exists {
		log.Debugf("[TUNNEL] Found device_id %s from pending connection notification (key: %s)", deviceID, key)
		return deviceID, true
	}

	// Strategy 2: Check if this source port has been seen before for any device
	// This works for subsequent connections from the same device
	deviceIDs, exists := ts.authenticatedIPs[ipStr]
	if exists {
		for deviceID := range deviceIDs {
			if deviceConn, ok := ts.devices[deviceID]; ok && deviceConn.IsAuthenticated {
				// Check if we've seen this source port for this device
				if deviceConn.SourcePorts[srcPort] {
					log.Debugf("[TUNNEL] Found device_id %s by known source port %d", deviceID, srcPort)
					return deviceID, true
				}
			}
		}

		// Strategy 3: If only one device from this IP, return it (simple case)
		if len(deviceIDs) == 1 {
			for deviceID := range deviceIDs {
				if deviceConn, ok := ts.devices[deviceID]; ok && deviceConn.IsAuthenticated {
					log.Debugf("[TUNNEL] Single device from IP %s, identified as %s", ipStr, deviceID)
					return deviceID, true
				}
			}
		}
	}

	// Strategy 4: Cannot reliably identify device - return false
	// Device should have sent CONNECTION_START message before making connection
	log.Warnf("[TUNNEL] Cannot uniquely identify device for IP %s, src_port %d (no pending connection notification)", ipStr, srcPort)
	return "", false
}

// HandleConnectionStart processes a CONNECTION_START message from device
// Device notifies server about a new connection it's about to make
func (ts *TunnelServer) HandleConnectionStart(deviceID string, clientIP net.IP, srcPort uint16) {
	ts.devicesMux.Lock()
	defer ts.devicesMux.Unlock()

	ipStr := clientIP.String()
	key := fmt.Sprintf("%s:%d", ipStr, srcPort)

	// Store pending connection (will be cleaned up when connection arrives or times out)
	ts.pendingConnections[key] = deviceID

	log.Infof("[TUNNEL] Device %s notified about connection: %s (will expire in 30s)", deviceID, key)

	// Clean up after 30 seconds if connection doesn't arrive
	go func() {
		time.Sleep(30 * time.Second)
		ts.devicesMux.Lock()
		if ts.pendingConnections[key] == deviceID {
			delete(ts.pendingConnections, key)
			log.Debugf("[TUNNEL] Cleaned up expired pending connection: %s", key)
		}
		ts.devicesMux.Unlock()
	}()
}

// GetDeviceIDForConnection returns the device_id for a specific connection tuple
// This allows identifying which device a packet belongs to when multiple devices share the same IP
func (ts *TunnelServer) GetDeviceIDForConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) (string, bool) {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()

	tuple := ConnectionTuple{
		SrcIP:   srcIP.String(),
		SrcPort: srcPort,
		DstIP:   dstIP.String(),
		DstPort: dstPort,
	}

	// Log lookup attempt
	log.Debugf("[CONNECTION_MAP] Looking up connection: %s:%d -> %s:%d", tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort)

	entry, exists := ts.connectionMap[tuple]

	if exists {
		// Update LastSeen timestamp (connection is still active)
		entry.LastSeen = time.Now()
		log.Infof("[CONNECTION_MAP] ✓ FOUND: %s:%d -> %s:%d → device_id: %s (age: %v)",
			tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort, entry.DeviceID, time.Since(entry.CreatedAt))
		return entry.DeviceID, true
	} else {
		// Log all existing map entries for debugging (show entries with same source IP)
		log.Warnf("[CONNECTION_MAP] ✗ NOT FOUND: %s:%d -> %s:%d", tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort)

		// Show all map entries with the same source IP for debugging
		matchingEntries := 0
		for mapTuple, mapEntry := range ts.connectionMap {
			if mapTuple.SrcIP == tuple.SrcIP {
				matchingEntries++
				log.Infof("[CONNECTION_MAP]   Existing entry [%d]: %s:%d -> %s:%d → device_id: %s (age: %v, last_seen: %v)",
					matchingEntries, mapTuple.SrcIP, mapTuple.SrcPort, mapTuple.DstIP, mapTuple.DstPort,
					mapEntry.DeviceID, time.Since(mapEntry.CreatedAt), time.Since(mapEntry.LastSeen))
			}
		}

		if matchingEntries == 0 {
			log.Debugf("[CONNECTION_MAP]   No entries found for source IP: %s (map has %d total entries)",
				tuple.SrcIP, len(ts.connectionMap))
		} else {
			log.Infof("[CONNECTION_MAP]   Found %d existing entries for source IP %s (map has %d total entries)",
				matchingEntries, tuple.SrcIP, len(ts.connectionMap))
		}
	}

	return "", false
}

// RegisterConnection registers a connection tuple with a device_id
// This should be called when a new connection is established
func (ts *TunnelServer) RegisterConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, deviceID string) {
	ts.devicesMux.Lock()
	defer ts.devicesMux.Unlock()

	tuple := ConnectionTuple{
		SrcIP:   srcIP.String(),
		SrcPort: srcPort,
		DstIP:   dstIP.String(),
		DstPort: dstPort,
	}

	now := time.Now()

	// Check if entry already exists
	if existingEntry, exists := ts.connectionMap[tuple]; exists {
		if existingEntry.DeviceID != deviceID {
			log.Warnf("[CONNECTION_MAP] ⚠ OVERWRITING: %s:%d -> %s:%d (old: %s, new: %s)",
				tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort, existingEntry.DeviceID, deviceID)
		} else {
			// Update LastSeen for existing entry
			existingEntry.LastSeen = now
			log.Debugf("[CONNECTION_MAP] Entry already exists: %s:%d -> %s:%d → device_id: %s (updating LastSeen)",
				tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort, deviceID)
			return // Don't recreate, just update timestamp
		}
	}

	// Create new entry with timestamps
	ts.connectionMap[tuple] = &ConnectionMapEntry{
		DeviceID:  deviceID,
		LastSeen:  now,
		CreatedAt: now,
	}

	// Track this source port for the device (for future identification)
	if deviceConn, ok := ts.devices[deviceID]; ok {
		deviceConn.SourcePorts[srcPort] = true
		deviceConn.LastActivity = time.Now()

		// Limit the number of tracked ports to prevent memory bloat
		// Keep only the most recent 100 ports per device
		if len(deviceConn.SourcePorts) > 100 {
			// Remove oldest ports (simple strategy: remove random ones)
			// In production, you might want a more sophisticated LRU
			count := 0
			for port := range deviceConn.SourcePorts {
				if count >= 50 { // Remove half when over limit
					delete(deviceConn.SourcePorts, port)
				}
				count++
			}
		}
	}

	// Log all entries for this source IP after registration
	matchingEntries := 0
	for mapTuple := range ts.connectionMap {
		if mapTuple.SrcIP == tuple.SrcIP {
			matchingEntries++
		}
	}

	log.Infof("[CONNECTION_MAP] ✓ REGISTERED: %s:%d -> %s:%d → device_id: %s (total entries for %s: %d, map size: %d)",
		tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort, deviceID, tuple.SrcIP, matchingEntries, len(ts.connectionMap))
}

// UnregisterConnection removes a connection tuple when connection closes
// This is called when connection properly closes (FIN packet or connection error)
func (ts *TunnelServer) UnregisterConnection(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) {
	ts.devicesMux.Lock()
	defer ts.devicesMux.Unlock()

	tuple := ConnectionTuple{
		SrcIP:   srcIP.String(),
		SrcPort: srcPort,
		DstIP:   dstIP.String(),
		DstPort: dstPort,
	}

	if entry, exists := ts.connectionMap[tuple]; exists {
		delete(ts.connectionMap, tuple)
		age := time.Since(entry.CreatedAt)
		log.Infof("[CONNECTION_MAP] ✗ UNREGISTERED: %s:%d -> %s:%d → device_id: %s (connection closed, age: %v)",
			srcIP.String(), srcPort, dstIP.String(), dstPort, entry.DeviceID, age)
	} else {
		log.Debugf("[CONNECTION_MAP] Unregister called for non-existent connection: %s:%d -> %s:%d",
			srcIP.String(), srcPort, dstIP.String(), dstPort)
	}
}

// Connection timeout constants
const (
	ConnectionTimeout         = 5 * time.Minute // Remove connections inactive for 5 minutes
	ConnectionCleanupInterval = 1 * time.Minute // Run cleanup every 1 minute
)

// StartConnectionCleanup starts a background goroutine to periodically clean up stale connections
// This handles cases where connections don't properly close (no FIN packet, network issues, etc.)
func (ts *TunnelServer) StartConnectionCleanup() {
	ts.cleanupDone.Add(1)
	go func() {
		defer ts.cleanupDone.Done()

		ticker := time.NewTicker(ConnectionCleanupInterval)
		defer ticker.Stop()

		log.Infof("[CONNECTION_MAP] Started connection cleanup goroutine (interval: %v, timeout: %v)",
			ConnectionCleanupInterval, ConnectionTimeout)

		for {
			select {
			case <-ticker.C:
				ts.cleanupStaleConnections()
			case <-ts.cleanupStop:
				log.Infof("[CONNECTION_MAP] Stopping connection cleanup goroutine")
				return
			}
		}
	}()
}

// StopConnectionCleanup stops the cleanup goroutine
func (ts *TunnelServer) StopConnectionCleanup() {
	close(ts.cleanupStop)
	ts.cleanupDone.Wait()
	log.Infof("[CONNECTION_MAP] Connection cleanup goroutine stopped")
}

// cleanupStaleConnections removes connections that haven't been seen for ConnectionTimeout
func (ts *TunnelServer) cleanupStaleConnections() {
	ts.devicesMux.Lock()
	defer ts.devicesMux.Unlock()

	now := time.Now()
	removedCount := 0
	var removedEntries []string

	for tuple, entry := range ts.connectionMap {
		timeSinceLastSeen := now.Sub(entry.LastSeen)
		if timeSinceLastSeen > ConnectionTimeout {
			removedCount++
			removedEntries = append(removedEntries,
				fmt.Sprintf("%s:%d->%s:%d(%s,age:%v)",
					tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort,
					entry.DeviceID, timeSinceLastSeen))
			delete(ts.connectionMap, tuple)
		}
	}

	if removedCount > 0 {
		log.Warnf("[CONNECTION_MAP] Cleaned up %d stale connection(s) (inactive > %v): %v (remaining: %d)",
			removedCount, ConnectionTimeout, removedEntries, len(ts.connectionMap))
	} else {
		log.Debugf("[CONNECTION_MAP] Cleanup check: %d connections active, none expired", len(ts.connectionMap))
	}
}

// CleanupPendingConnection removes a pending connection notification
// Called when the actual connection arrives
func (ts *TunnelServer) CleanupPendingConnection(clientIP net.IP, srcPort uint16) {
	ts.devicesMux.Lock()
	defer ts.devicesMux.Unlock()

	key := fmt.Sprintf("%s:%d", clientIP.String(), srcPort)
	if _, exists := ts.pendingConnections[key]; exists {
		delete(ts.pendingConnections, key)
		log.Debugf("[TUNNEL] Cleaned up pending connection notification: %s", key)
	}
}

// GetAllDeviceIDsForIP returns all device_ids associated with an IP (for logging/debugging)
func (ts *TunnelServer) GetAllDeviceIDsForIP(clientIP net.IP) []string {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()

	ipStr := clientIP.String()
	deviceIDs, exists := ts.authenticatedIPs[ipStr]
	if !exists {
		return nil
	}

	result := make([]string, 0, len(deviceIDs))
	for deviceID := range deviceIDs {
		result = append(result, deviceID)
	}
	return result
}

// IsDeviceIDValid checks if a device_id is currently authenticated
func (ts *TunnelServer) IsDeviceIDValid(deviceID string) bool {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()

	if deviceConn, ok := ts.devices[deviceID]; ok && deviceConn.IsAuthenticated {
		return true
	}
	return false
}

// keepAuthConnectionAlive keeps the authentication connection alive (simplified - no packet processing)
func (ts *TunnelServer) keepAuthConnectionAlive(tlsConn *tls.Conn, deviceID string) {
	// Keep the connection alive by monitoring it without actively reading
	// The connection will stay open as long as the client keeps it open
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	// Channel to detect actual connection closure
	connClosed := make(chan error, 1)

	// Start a goroutine to detect connection closure by attempting a non-blocking read
	// We use a very long timeout and only check for actual closure (EOF, connection reset)
	go func() {
		buffer := make([]byte, 1)
		for {
			// Set a very long read deadline - we're just checking if connection is alive
			// Don't treat timeouts as connection closure
			tlsConn.SetReadDeadline(time.Now().Add(5 * time.Minute))
			n, err := tlsConn.Read(buffer)
			if err != nil {
				// Only treat actual connection errors as closure, not timeouts
				if err == io.EOF {
					connClosed <- err
					return
				}
				// Check if it's a network error (connection reset, etc.)
				if netErr, ok := err.(net.Error); ok {
					if !netErr.Timeout() {
						// Not a timeout, actual connection error
						connClosed <- err
						return
					}
					// Timeout is OK, connection is still alive, just no data
					continue
				}
				// Other errors might indicate closure
				connClosed <- err
				return
			}
			// If we receive data, it's unexpected but connection is alive
			if n > 0 {
				log.Debugf("[TUNNEL] Received unexpected data from device %s (keepalive?)", deviceID)
			}
		}
	}()

	// Monitor connection
	for {
		select {
		case err := <-connClosed:
			// Actual connection closure detected
			if err == io.EOF {
				log.Infof("[TUNNEL] Device %s connection closed (EOF)", deviceID)
			} else {
				log.Infof("[TUNNEL] Device %s connection closed: %v", deviceID, err)
			}
			goto cleanup
		case <-ticker.C:
			// Periodically check if connection is still valid
			// Check connection state without reading
			state := tlsConn.ConnectionState()
			if !state.HandshakeComplete {
				log.Warnf("[TUNNEL] Device %s handshake incomplete, connection may be closing", deviceID)
				// Don't close immediately, wait for actual closure signal
			} else {
				log.Debugf("[TUNNEL] Device %s connection still alive (handshake complete)", deviceID)
			}
		}
	}

cleanup:
	// Close the TLS connection
	tlsConn.Close()

	// Remove device and IP mapping when connection closes
	ts.devicesMux.Lock()
	deviceConn, exists := ts.devices[deviceID]
	if exists {
		// Remove unique ID mapping
		if deviceConn.UniqueID != "" {
			delete(ts.uniqueIDMap, deviceConn.UniqueID)
			log.Debugf("[TUNNEL] Removed unique ID mapping: %s -> %s", deviceConn.UniqueID, deviceID)
		}
	}
	delete(ts.devices, deviceID)

	// Remove this device_id from IP mapping (but keep other device_ids for the same IP)
	// Find which IP(s) this device_id was associated with
	for ip, deviceIDs := range ts.authenticatedIPs {
		if deviceIDs[deviceID] {
			delete(deviceIDs, deviceID)
			// If no more device_ids for this IP, remove the IP entry entirely
			if len(deviceIDs) == 0 {
				delete(ts.authenticatedIPs, ip)
				log.Infof("[TUNNEL] Removed IP mapping for %s (last device %s disconnected)", ip, deviceID)
			} else {
				log.Infof("[TUNNEL] Removed device_id %s from IP %s (%d device(s) still active)",
					deviceID, ip, len(deviceIDs))
			}
		}
	}
	ts.devicesMux.Unlock()
	log.Infof("[TUNNEL] Device %s disconnected", deviceID)
}

// SetProxy sets the proxy reference for processing packets
func (ts *TunnelServer) SetProxy(proxy interface{}) {
	ts.devicesMux.Lock()
	defer ts.devicesMux.Unlock()
	ts.proxy = proxy
	if proxy != nil {
		log.Infof("[TUNNEL] Proxy reference set successfully")
	} else {
		log.Warnf("[TUNNEL] Proxy reference set to nil")
	}
}

// ProxyInterface defines the interface we need from Proxy
type ProxyInterface interface {
	HandleTunnelConnection(ctx context.Context, conn net.Conn, originalDst *net.TCPAddr) error
}

// Start starts the tunnel server on the specified address
func (ts *TunnelServer) Start(addr string) error {
	var err error
	ts.listener, err = tls.Listen("tcp", addr, ts.tlsConfig)
	if err != nil {
		return fmt.Errorf("failed to start tunnel server: %w", err)
	}

	log.Infof("[TUNNEL] TLS tunnel server listening on %s", addr)

	go ts.acceptConnections()
	return nil
}

// acceptConnections accepts incoming TLS connections
func (ts *TunnelServer) acceptConnections() {
	log.Infof("[TUNNEL] Accepting connections...")
	for {
		conn, err := ts.listener.Accept()
		if err != nil {
			log.Errorf("[TUNNEL] Failed to accept connection: %v", err)
			continue
		}

		remoteAddr := conn.RemoteAddr().String()
		log.Infof("[TUNNEL] New connection accepted from %s", remoteAddr)

		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			log.Errorf("[TUNNEL] Connection is not TLS from %s", remoteAddr)
			conn.Close()
			continue
		}

		// With tls.Listen, the handshake is performed automatically during Accept()
		// The connection is already handshaken at this point
		log.Infof("[TUNNEL] TLS connection established with %s", remoteAddr)

		// Handle each connection in a goroutine
		go ts.handleConnection(tlsConn)
	}
}

// handleConnection handles a single device connection
func (ts *TunnelServer) handleConnection(tlsConn *tls.Conn) {
	// NOTE: We do NOT defer Close() here because we need to keep the connection alive
	// The connection will be closed by keepAuthConnectionAlive when it detects closure
	// defer tlsConn.Close() // REMOVED - connection must stay open for keepalive

	remoteAddr := tlsConn.RemoteAddr().String()
	log.Infof("[TUNNEL] New connection from %s", remoteAddr)

	// Read HELLO message
	msgType, payload, err := ts.readMessage(tlsConn)
	if err != nil {
		log.Errorf("[TUNNEL] Failed to read HELLO from %s: %v", remoteAddr, err)
		return
	}

	if msgType != MsgTypeHello {
		log.Errorf("[TUNNEL] Expected HELLO, got message type: 0x%02x", msgType)
		ts.sendError(tlsConn, "Expected HELLO message")
		return
	}

	// Parse HELLO message
	var hello HelloMessage
	if err := json.Unmarshal(payload, &hello); err != nil {
		log.Errorf("[TUNNEL] Failed to parse HELLO: %v", err)
		ts.sendError(tlsConn, "Invalid HELLO format")
		return
	}

	log.Infof("[TUNNEL] HELLO received from device_id: %s", hello.DeviceID)

	// Authenticate device (static for now)
	authenticated := ts.authenticateDevice(hello.DeviceID)

	// Send ACK response
	ack := ACKMessage{
		MsgType: "ACK",
		Status:  "authenticated",
	}
	if !authenticated {
		ack.Status = "rejected"
		ack.Message = "Invalid device_id"
	}

	ackJSON, _ := json.Marshal(ack)
	if err := ts.sendMessage(tlsConn, MsgTypeACK, ackJSON); err != nil {
		log.Errorf("[TUNNEL] Failed to send ACK: %v", err)
		return
	}

	if !authenticated {
		log.Warnf("[TUNNEL] Device %s authentication failed", hello.DeviceID)
		return
	}

	// Extract source port from TLS tunnel connection (unique identifier per device)
	var tunnelSrcPort uint16
	if tcpAddr, ok := tlsConn.RemoteAddr().(*net.TCPAddr); ok {
		tunnelSrcPort = uint16(tcpAddr.Port)
	} else {
		// Fallback: try to parse from string
		_, portStr, err := net.SplitHostPort(tlsConn.RemoteAddr().String())
		if err == nil {
			if port, err := strconv.ParseUint(portStr, 10, 16); err == nil {
				tunnelSrcPort = uint16(port)
			}
		}
	}

	// Compute unique identifier (priority: internal_ip > mac_address > tunnel_port)
	uniqueID := ""
	if hello.InternalIP != "" {
		uniqueID = "ip:" + hello.InternalIP
	} else if hello.MACAddress != "" {
		uniqueID = "mac:" + hello.MACAddress
	} else {
		uniqueID = fmt.Sprintf("tunnel:%d", tunnelSrcPort)
	}

	// Store authenticated connection
	deviceConn := &DeviceConnection{
		DeviceID:        hello.DeviceID,
		Conn:            tlsConn,
		TLSConn:         tlsConn,
		IsAuthenticated: true,
		LastActivity:    time.Now(),            // Track when device authenticated
		TunnelSrcPort:   tunnelSrcPort,         // Unique identifier: TLS tunnel source port
		SourcePorts:     make(map[uint16]bool), // Track source ports for this device
		InternalIP:      hello.InternalIP,      // Device's internal IP
		MACAddress:      hello.MACAddress,      // Device's MAC address
		Hostname:        hello.Hostname,        // Device hostname
		UniqueID:        uniqueID,              // Computed unique identifier
	}

	ts.devicesMux.Lock()
	// Close existing connection if device reconnects (same device_id)
	if oldConn, exists := ts.devices[hello.DeviceID]; exists {
		log.Warnf("[TUNNEL] Device %s reconnected, closing old connection", hello.DeviceID)
		oldConn.TLSConn.Close()
		// Remove old unique ID mapping
		if oldConn.UniqueID != "" {
			delete(ts.uniqueIDMap, oldConn.UniqueID)
		}
	}
	ts.devices[hello.DeviceID] = deviceConn

	// Store unique ID mapping (robust device identification)
	if uniqueID != "" {
		ts.uniqueIDMap[uniqueID] = hello.DeviceID
		log.Infof("[TUNNEL] Mapped unique identifier %s to device_id %s", uniqueID, hello.DeviceID)
	}

	// Extract and store client IP from connection
	clientIP := extractClientIP(tlsConn.RemoteAddr())
	if clientIP != nil {
		ipStr := clientIP.String()
		// Store IP -> device_id mapping (supports multiple device_ids per IP)
		if ts.authenticatedIPs[ipStr] == nil {
			ts.authenticatedIPs[ipStr] = make(map[string]bool)
		}
		ts.authenticatedIPs[ipStr][hello.DeviceID] = true

		// Count total device_ids for this IP
		totalDevices := len(ts.authenticatedIPs[ipStr])
		log.Infof("[TUNNEL] Mapped client IP %s to device_id %s (unique_id: %s, total devices from this IP: %d)",
			ipStr, hello.DeviceID, uniqueID, totalDevices)
	}
	ts.devicesMux.Unlock()

	log.Infof("[TUNNEL] Device %s authenticated and tunnel established", hello.DeviceID)

	// Process all TCP packets through the tunnel
	// All traffic (authentication + data packets) goes through this tunnel
	go ts.keepAlive(tlsConn, hello.DeviceID)
}

// authenticateDevice authenticates a device based on device_id (hardcoded for now)
func (ts *TunnelServer) authenticateDevice(deviceID string) bool {
	// Hardcoded device_id validation - accept only valid device_ids
	// TODO: Replace with database/API lookup
	validDeviceIDs := []string{
		"asdfg-1234-12345-123asd",
		"bsdfg-1234-12345-123asd", // Example device_id
		// Add more valid device_ids here
	}

	for _, validID := range validDeviceIDs {
		if deviceID == validID {
			log.Infof("[TUNNEL] Device_id %s is valid", deviceID)
			return true
		}
	}

	log.Warnf("[TUNNEL] Device_id %s is not in the valid list", deviceID)
	return false
}

// readMessage reads a message from TLS connection
func (ts *TunnelServer) readMessage(tlsConn *tls.Conn) (uint8, []byte, error) {
	// Read message length (2 bytes)
	var length uint16
	if err := binary.Read(tlsConn, binary.BigEndian, &length); err != nil {
		return 0, nil, err
	}

	if length < 1 {
		return 0, nil, fmt.Errorf("invalid message length: %d", length)
	}

	// Read message type (1 byte)
	var msgType uint8
	if err := binary.Read(tlsConn, binary.BigEndian, &msgType); err != nil {
		return 0, nil, err
	}

	// Read payload
	payloadLen := length - 1
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(tlsConn, payload); err != nil {
			return 0, nil, err
		}
	}

	return msgType, payload, nil
}

// sendMessage sends a message through TLS connection
func (ts *TunnelServer) sendMessage(tlsConn *tls.Conn, msgType uint8, payload []byte) error {
	length := uint16(1 + len(payload)) // 1 byte for msg_type + payload

	// Write message length
	if err := binary.Write(tlsConn, binary.BigEndian, length); err != nil {
		return err
	}

	// Write message type
	if err := binary.Write(tlsConn, binary.BigEndian, msgType); err != nil {
		return err
	}

	// Write payload
	if len(payload) > 0 {
		if _, err := tlsConn.Write(payload); err != nil {
			return err
		}
	}

	return nil
}

// sendError sends an error message
func (ts *TunnelServer) sendError(tlsConn *tls.Conn, message string) {
	errorMsg := map[string]string{
		"msg_type": "ERROR",
		"message":  message,
	}
	errorJSON, _ := json.Marshal(errorMsg)
	ts.sendMessage(tlsConn, MsgTypeError, errorJSON)
}

// keepAlive keeps the connection alive and processes TCP packets
func (ts *TunnelServer) keepAlive(tlsConn *tls.Conn, deviceID string) {
	buffer := make([]byte, 65536)
	log.Infof("[TUNNEL-KEEPALIVE] Starting keepAlive for device %s", deviceID)

	for {
		// Read message length
		log.Debugf("[TUNNEL-KEEPALIVE] Waiting for message from device %s...", deviceID)
		var msgLen uint16
		if err := binary.Read(tlsConn, binary.BigEndian, &msgLen); err != nil {
			if err != io.EOF {
				log.Errorf("[TUNNEL-KEEPALIVE] Error reading message length from device %s: %v", deviceID, err)
			} else {
				log.Infof("[TUNNEL-KEEPALIVE] Device %s connection closed (EOF) - breaking keepAlive loop", deviceID)
			}
			break
		}
		log.Debugf("[TUNNEL-KEEPALIVE] Received message length: %d from device %s", msgLen, deviceID)

		// Check message length (msgLen includes the 1-byte message type)
		// Maximum payload size is 65535 bytes (uint16 max - 1 for msg_type)
		if msgLen < 1 || msgLen > 65535 {
			log.Errorf("[TUNNEL] Invalid message length: %d from device %s (must be 1-65535)", msgLen, deviceID)
			// Send error response and continue
			ts.sendError(tlsConn, fmt.Sprintf("Invalid message length: %d", msgLen))
			continue
		}

		// Also check that payload won't exceed buffer size
		payloadLen := msgLen - 1
		if int(payloadLen) > len(buffer) {
			log.Errorf("[TUNNEL] Payload too large: %d bytes (max: %d) from device %s", payloadLen, len(buffer), deviceID)
			ts.sendError(tlsConn, fmt.Sprintf("Payload too large: %d bytes", payloadLen))
			continue
		}

		// Read message type
		var msgType uint8
		if err := binary.Read(tlsConn, binary.BigEndian, &msgType); err != nil {
			log.Errorf("[TUNNEL] Error reading message type from device %s: %v", deviceID, err)
			break
		}

		// Read payload (payloadLen already calculated above)
		if payloadLen > 0 {
			if _, err := io.ReadFull(tlsConn, buffer[:payloadLen]); err != nil {
				log.Errorf("[TUNNEL] Error reading payload from device %s: %v", deviceID, err)
				break
			}
		}

		// Process CONNECTION_START message (device notifies about new connection)
		if msgType == MsgTypeConnectionStart {
			var connStart ConnectionStartMessage
			if err := json.Unmarshal(buffer[:payloadLen], &connStart); err != nil {
				log.Errorf("[TUNNEL] Failed to parse CONNECTION_START from device %s: %v", deviceID, err)
				ts.sendError(tlsConn, "Invalid CONNECTION_START format")
				continue
			}

			// Get client IP from TLS connection
			clientIP := extractClientIP(tlsConn.RemoteAddr())
			if clientIP != nil {
				ts.HandleConnectionStart(deviceID, clientIP, connStart.SrcPort)
				log.Infof("[TUNNEL] Device %s starting connection: src_port=%d, dst=%s:%d, domain=%s",
					deviceID, connStart.SrcPort, connStart.DstIP, connStart.DstPort, connStart.Domain)
			} else {
				log.Warnf("[TUNNEL] Cannot extract client IP for CONNECTION_START from device %s", deviceID)
			}
			continue
		}

		// Process TCP packet (outbound from client)
		if msgType == 0x03 { // MSG_TYPE_TCP_PACKET_OUTBOUND
			log.Infof("[TUNNEL] Received TCP packet from device %s, payload_len: %d", deviceID, payloadLen)
			if err := ts.processTCPPacket(tlsConn, deviceID, buffer[:payloadLen]); err != nil {
				log.Errorf("[TUNNEL] Error processing TCP packet from device %s: %v", deviceID, err)
				// Continue processing other packets - don't break the connection
			} else {
				log.Debugf("[TUNNEL] Successfully processed TCP packet from device %s", deviceID)
			}
		} else if msgType == 0x05 { // MSG_TYPE_ERROR
			log.Warnf("[TUNNEL] Received error message from device %s", deviceID)
		} else {
			log.Warnf("[TUNNEL] Unknown message type: 0x%02x from device %s", msgType, deviceID)
		}
	}

	// Remove device from map when connection closes
	ts.devicesMux.Lock()
	delete(ts.devices, deviceID)
	ts.devicesMux.Unlock()
	log.Infof("[TUNNEL] Device %s disconnected", deviceID)
}

// TCPPacketMetadata contains metadata for a TCP packet from tunnel
type TCPPacketMetadata struct {
	FlowID       uint32
	OrigDstIP    uint32 // network order
	OrigDstPort  uint16 // network order
	ClientIP     uint32 // network order
	ClientPort   uint16 // network order
	PacketLength uint32
	DeviceID     string // Device ID embedded in packet metadata (for robust identification)
	PacketData   []byte
}

// processTCPPacket processes a TCP packet received from the tunnel
// Packet format (v2 with device_id):
// [4 bytes: flow_id]
// [4 bytes: orig_dst_ip]
// [2 bytes: orig_dst_port]
// [4 bytes: client_ip]
// [2 bytes: client_port]
// [4 bytes: packet_length]
// [2 bytes: device_id_length]
// [N bytes: device_id (UTF-8 string, null-terminated)]
// [packet_data]
func (ts *TunnelServer) processTCPPacket(tlsConn *tls.Conn, deviceID string, payload []byte) error {
	// Minimum size: flow_id(4) + orig_dst_ip(4) + orig_dst_port(2) + client_ip(4) + client_port(2) + packet_length(4) + device_id_length(2) + at least 1 byte device_id + 1 byte data
	if len(payload) < 23 {
		return fmt.Errorf("packet too short: %d bytes", len(payload))
	}

	offset := 0

	// Decode metadata
	metadata := TCPPacketMetadata{
		FlowID:       binary.BigEndian.Uint32(payload[offset : offset+4]),
		OrigDstIP:    binary.BigEndian.Uint32(payload[offset+4 : offset+8]),
		OrigDstPort:  binary.BigEndian.Uint16(payload[offset+8 : offset+10]),
		ClientIP:     binary.BigEndian.Uint32(payload[offset+10 : offset+14]),
		ClientPort:   binary.BigEndian.Uint16(payload[offset+14 : offset+16]),
		PacketLength: binary.BigEndian.Uint32(payload[offset+16 : offset+20]),
	}
	offset = 20

	// Read device_id length
	deviceIDLen := binary.BigEndian.Uint16(payload[offset : offset+2])
	offset += 2

	if deviceIDLen > 256 { // Sanity check: device_id shouldn't be longer than 256 bytes
		return fmt.Errorf("invalid device_id length: %d", deviceIDLen)
	}

	if len(payload) < offset+int(deviceIDLen) {
		return fmt.Errorf("packet too short for device_id: need %d bytes, have %d", offset+int(deviceIDLen), len(payload))
	}

	// Extract device_id from packet (embedded in packet metadata)
	metadata.DeviceID = string(payload[offset : offset+int(deviceIDLen)])
	offset += int(deviceIDLen)

	// Use device_id from packet if provided, otherwise fall back to connection device_id
	if metadata.DeviceID != "" {
		deviceID = metadata.DeviceID
		log.Debugf("[TUNNEL] Using device_id from packet metadata: %s", deviceID)
	}

	// Validate packet length
	if metadata.PacketLength > uint32(len(payload)-offset) || metadata.PacketLength > 65536 {
		return fmt.Errorf("invalid packet length: %d (available: %d)", metadata.PacketLength, len(payload)-offset)
	}

	metadata.PacketData = payload[offset : offset+int(metadata.PacketLength)]

	log.Infof("[FLOW-2-SERVER] === RECEIVED TCP PACKET FROM TUNNEL ===")
	log.Infof("[FLOW-2-SERVER] Device ID: %s", deviceID)
	log.Infof("[FLOW-2-SERVER] Flow ID: %d", metadata.FlowID)
	log.Infof("[FLOW-2-SERVER] Packet length: %d bytes", metadata.PacketLength)
	log.Infof("[FLOW-2-SERVER] Original destination: %d.%d.%d.%d:%d",
		(metadata.OrigDstIP>>24)&0xFF, (metadata.OrigDstIP>>16)&0xFF,
		(metadata.OrigDstIP>>8)&0xFF, metadata.OrigDstIP&0xFF, metadata.OrigDstPort)
	log.Infof("[FLOW-2-SERVER] Client: %d.%d.%d.%d:%d",
		(metadata.ClientIP>>24)&0xFF, (metadata.ClientIP>>16)&0xFF,
		(metadata.ClientIP>>8)&0xFF, metadata.ClientIP&0xFF, metadata.ClientPort)

	// Get or create flow
	log.Infof("[FLOW-2-SERVER] Getting or creating flow %d for device %s", metadata.FlowID, deviceID)
	flow := ts.getOrCreateFlow(metadata, deviceID, tlsConn)
	if flow == nil {
		log.Errorf("[FLOW-2-SERVER] ERROR: Failed to get or create flow %d", metadata.FlowID)
		return fmt.Errorf("failed to get or create flow %d", metadata.FlowID)
	}
	log.Infof("[FLOW-2-SERVER] Flow %d ready, device_id='%s'", flow.FlowID, flow.DeviceID)

	// Extract TCP payload and header info from IP packet
	tcpPayload, tcpHeaderInfo, err := ts.extractTCPPayloadAndHeader(metadata.PacketData)
	if err != nil {
		log.Errorf("[TUNNEL] Failed to extract TCP payload: %v", err)
		return err
	}

	// Debug: Log TCP header info
	if tcpHeaderInfo != nil {
		log.Infof("[FLOW-2-SERVER] TCP header info: SYN=%v, ACK=%v, FIN=%v, RST=%v, SeqNum=%d, AckNum=%d, payload_len=%d",
			tcpHeaderInfo.SYN, tcpHeaderInfo.ACK, tcpHeaderInfo.FIN, tcpHeaderInfo.RST,
			tcpHeaderInfo.SeqNum, tcpHeaderInfo.AckNum, len(tcpPayload))
	} else {
		log.Warnf("[FLOW-2-SERVER] WARNING: tcpHeaderInfo is nil for flow %d", metadata.FlowID)
	}

	// Update flow TCP state
	if tcpHeaderInfo != nil {
		flow.CloseMux.Lock()
		flow.LastSeqNum = tcpHeaderInfo.SeqNum
		flow.LastAckNum = tcpHeaderInfo.AckNum
		// Initialize response sequence numbers if this is the first packet
		if flow.ResponseSeq == 0 {
			flow.ResponseSeq = 1000 // Initial sequence number for server
			flow.ResponseAck = tcpHeaderInfo.SeqNum + uint32(len(tcpPayload))
			if tcpHeaderInfo.SYN {
				flow.ResponseAck++ // SYN consumes 1 byte
			}
		} else {
			// Update ACK number based on received data
			flow.ResponseAck = tcpHeaderInfo.SeqNum + uint32(len(tcpPayload))
			if tcpHeaderInfo.SYN || tcpHeaderInfo.FIN {
				flow.ResponseAck++ // SYN/FIN consume 1 byte
			}
		}
		flow.CloseMux.Unlock()
	}

	// Handle SYN packets specially - generate SYN-ACK response
	// Also handle first packet of a flow (even if not SYN) - client might have missed the SYN
	flow.CloseMux.Lock()
	isFirstPacket := (flow.ResponseSeq == 0) // First packet if ResponseSeq hasn't been initialized
	flow.CloseMux.Unlock()

	if tcpHeaderInfo != nil && ((tcpHeaderInfo.SYN && !tcpHeaderInfo.ACK) || isFirstPacket) {
		if tcpHeaderInfo.SYN && !tcpHeaderInfo.ACK {
			log.Infof("[FLOW-2-SERVER] Received SYN packet for flow %d, generating SYN-ACK", metadata.FlowID)
		} else if isFirstPacket {
			log.Infof("[FLOW-2-SERVER] Received first packet (non-SYN) for flow %d, generating SYN-ACK anyway", metadata.FlowID)
		}

		// Generate SYN-ACK response packet
		synAckPacket, err := ts.buildSYNACKPacket(flow, tcpHeaderInfo)
		if err != nil {
			log.Errorf("[FLOW-2-SERVER] Failed to build SYN-ACK for flow %d: %v", metadata.FlowID, err)
			return err
		}

		// Send SYN-ACK back through tunnel
		log.Infof("[FLOW-2-SERVER] Sending SYN-ACK for flow %d through tunnel (tlsConn=%p, RemoteAddr=%s)",
			metadata.FlowID, tlsConn, tlsConn.RemoteAddr().String())
		if err := ts.sendTCPPacketResponse(tlsConn, metadata.FlowID, synAckPacket); err != nil {
			log.Errorf("[FLOW-2-SERVER] Failed to send SYN-ACK for flow %d: %v", metadata.FlowID, err)
			return err
		}

		log.Infof("[FLOW-2-SERVER] SYN-ACK sent successfully for flow %d (wrote %d bytes to TLS connection)", metadata.FlowID, 2+1+4+4+len(synAckPacket))
		// Don't start processing yet - wait for actual data (TLS ClientHello)
		return nil
	}

	// Handle other control packets (ACK, FIN, RST) without payload
	if len(tcpPayload) == 0 {
		log.Debugf("[TUNNEL] Control packet (no payload) for flow %d - not starting processing yet", metadata.FlowID)
		return nil
	}

	// Add TCP payload to input buffer
	flow.InputMux.Lock()
	flow.InputBuffer.Write(tcpPayload)
	flow.InputMux.Unlock()

	// Start processing flow through proxy if not already started
	// Only start processing when we have actual data (not just control packets)
	flow.ProcessingMux.Lock()
	if !flow.Processing {
		flow.Processing = true
		flow.ProcessingMux.Unlock()
		// Start processing in a goroutine
		log.Infof("[FLOW-2-SERVER] Starting processing flow %d through proxy (first data packet, device_id='%s')", metadata.FlowID, flow.DeviceID)
		go ts.processFlowThroughProxy(flow)
	} else {
		flow.ProcessingMux.Unlock()
		log.Debugf("[FLOW-2-SERVER] Flow %d already processing, skipping", metadata.FlowID)
	}

	// Signal the connection that data is available
	// Only signal if the connection is not closed
	if flow.Conn != nil {
		flow.Conn.closeMux.Lock()
		closed := flow.Conn.closed
		flow.Conn.closeMux.Unlock()

		if !closed {
			flow.Conn.signalDataAvailable()
		} else {
			log.Debugf("[TUNNEL] Not signaling data available for flow %d - connection is closed", metadata.FlowID)
		}
	}

	return nil
}

// TCPHeaderInfo contains extracted TCP header information
type TCPHeaderInfo struct {
	SeqNum uint32
	AckNum uint32
	SYN    bool
	ACK    bool
	FIN    bool
	RST    bool
	PSH    bool
}

// extractTCPPayloadAndHeader extracts TCP payload and header info from IP packet
func (ts *TunnelServer) extractTCPPayloadAndHeader(ipPacket []byte) ([]byte, *TCPHeaderInfo, error) {
	if len(ipPacket) < 20 {
		return nil, nil, fmt.Errorf("packet too short for IP header")
	}

	// Check IP version (first 4 bits)
	ipVersion := (ipPacket[0] >> 4) & 0x0F
	if ipVersion != 4 {
		return nil, nil, fmt.Errorf("not IPv4 packet")
	}

	// Get IP header length (IHL - Internet Header Length, in 32-bit words)
	ihl := (ipPacket[0] & 0x0F) * 4
	if len(ipPacket) < int(ihl) {
		return nil, nil, fmt.Errorf("IP header incomplete")
	}

	// Get protocol
	protocol := ipPacket[9]
	if protocol != 6 { // TCP
		return nil, nil, fmt.Errorf("not TCP packet, protocol: %d", protocol)
	}

	// Get total length
	totalLength := binary.BigEndian.Uint16(ipPacket[2:4])
	if len(ipPacket) < int(totalLength) {
		return nil, nil, fmt.Errorf("packet incomplete, expected %d bytes, got %d", totalLength, len(ipPacket))
	}

	// TCP header starts after IP header
	if len(ipPacket) < int(ihl)+20 {
		return nil, nil, fmt.Errorf("packet too short for TCP header")
	}

	// Get TCP header length (Data Offset, in 32-bit words)
	tcpHeaderLen := ((ipPacket[ihl+12] >> 4) & 0x0F) * 4
	if len(ipPacket) < int(ihl)+int(tcpHeaderLen) {
		return nil, nil, fmt.Errorf("TCP header incomplete")
	}

	// Extract TCP header info
	tcpHeaderInfo := &TCPHeaderInfo{
		SeqNum: binary.BigEndian.Uint32(ipPacket[ihl+4 : ihl+8]),
		AckNum: binary.BigEndian.Uint32(ipPacket[ihl+8 : ihl+12]),
	}

	// Extract TCP flags
	flags := ipPacket[ihl+13]
	tcpHeaderInfo.FIN = (flags & 0x01) != 0
	tcpHeaderInfo.SYN = (flags & 0x02) != 0
	tcpHeaderInfo.RST = (flags & 0x04) != 0
	tcpHeaderInfo.PSH = (flags & 0x08) != 0
	tcpHeaderInfo.ACK = (flags & 0x10) != 0

	// TCP payload starts after TCP header
	tcpPayloadStart := int(ihl) + int(tcpHeaderLen)
	if len(ipPacket) <= tcpPayloadStart {
		// No payload (control packet)
		return nil, tcpHeaderInfo, nil
	}

	// Extract TCP payload
	tcpPayload := ipPacket[tcpPayloadStart:int(totalLength)]
	return tcpPayload, tcpHeaderInfo, nil
}

// extractTCPPayload extracts TCP payload from IP packet (legacy, kept for compatibility)
func (ts *TunnelServer) extractTCPPayload(ipPacket []byte) ([]byte, error) {
	payload, _, err := ts.extractTCPPayloadAndHeader(ipPacket)
	return payload, err
}

// getOrCreateFlow gets or creates a flow for processing
// Uses device_id from packet metadata (custom wrapping) for robust identification
func (ts *TunnelServer) getOrCreateFlow(metadata TCPPacketMetadata, deviceID string, tlsConn *tls.Conn) *TunnelFlow {
	ts.flowsMux.Lock()
	defer ts.flowsMux.Unlock()

	// Use device_id from packet metadata if available (custom wrapping)
	// This ensures robust device identification even when multiple devices share the same IP
	if metadata.DeviceID != "" {
		deviceID = metadata.DeviceID
		log.Debugf("[TUNNEL] Using device_id from packet metadata (custom wrapping): %s", deviceID)
	}

	// Check if flow exists
	if flow, exists := ts.flows[metadata.FlowID]; exists {
		// Flow already exists - check if it's closed
		flow.CloseMux.Lock()
		closed := flow.Closed
		flow.CloseMux.Unlock()

		if closed {
			// Flow was closed - check if it's still being processed
			flow.ProcessingMux.Lock()
			processing := flow.Processing
			flow.ProcessingMux.Unlock()

			if processing {
				// Flow is still being processed - don't delete, just log warning
				log.Warnf("[TUNNEL] Flow %d is marked closed but still processing - reusing existing flow (packet may be out of order)", metadata.FlowID)
				// Reopen the flow - it might have been closed prematurely
				flow.CloseMux.Lock()
				flow.Closed = false
				flow.CloseMux.Unlock()
				return flow
			} else {
				// Flow was closed and not processing - safe to remove and create new one
				log.Warnf("[TUNNEL] Flow %d was closed and not processing, removing and creating new flow", metadata.FlowID)
				delete(ts.flows, metadata.FlowID)
			}
		} else {
			// Update device_id if it changed (shouldn't happen, but handle gracefully)
			if flow.DeviceID != deviceID && metadata.DeviceID != "" {
				log.Warnf("[TUNNEL] Flow %d device_id changed from %s to %s (using packet metadata)",
					metadata.FlowID, flow.DeviceID, deviceID)
				flow.DeviceID = deviceID
			}
			log.Debugf("[TUNNEL] Reusing existing flow %d for device %s (flow already in map)", metadata.FlowID, deviceID)
			return flow
		}
	}

	// Create new flow
	flow := &TunnelFlow{
		FlowID:       metadata.FlowID,
		DeviceID:     deviceID, // Use device_id from packet metadata (custom wrapping)
		TLSConn:      tlsConn,
		OrigDstIP:    net.IP(make([]byte, 4)),
		OrigDstPort:  metadata.OrigDstPort,
		ClientIP:     net.IP(make([]byte, 4)),
		ClientPort:   metadata.ClientPort,
		InputBuffer:  bytes.NewBuffer(nil),
		OutputBuffer: bytes.NewBuffer(nil),
		Closed:       false,
		Processing:   false,
	}

	// Convert IP addresses from network order
	binary.BigEndian.PutUint32(flow.OrigDstIP, metadata.OrigDstIP)
	binary.BigEndian.PutUint32(flow.ClientIP, metadata.ClientIP)

	// Create tunnel connection wrapper
	flow.Conn = NewTunnelConn(flow, ts)

	ts.flows[metadata.FlowID] = flow

	// Don't start processing immediately - wait for actual data
	// Processing will be started when we receive data (not just control packets)
	log.Infof("[TUNNEL] Created new flow %d for device %s: %s:%d -> %s:%d",
		metadata.FlowID, deviceID,
		flow.ClientIP.String(), flow.ClientPort,
		flow.OrigDstIP.String(), flow.OrigDstPort)

	return flow
}

// processFlowThroughProxy processes a flow through the transparent proxy
func (ts *TunnelServer) processFlowThroughProxy(flow *TunnelFlow) {
	// Get proxy reference (with lock to ensure we see the latest value)
	ts.devicesMux.RLock()
	proxy := ts.proxy
	ts.devicesMux.RUnlock()

	if proxy == nil {
		log.Errorf("[TUNNEL] Proxy not set, cannot process flow %d", flow.FlowID)
		return
	}

	// Create original destination address
	originalDst := &net.TCPAddr{
		IP:   flow.OrigDstIP,
		Port: int(flow.OrigDstPort),
	}

	// Create a fake local address for the connection
	localAddr := &net.TCPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: int(flow.OrigDstPort),
	}

	// Set connection addresses
	flow.Conn.SetLocalAddr(localAddr)
	flow.Conn.SetRemoteAddr(&net.TCPAddr{
		IP:   flow.ClientIP,
		Port: int(flow.ClientPort),
	})

	log.Infof("[FLOW-3-PROXY] === PROCESSING FLOW THROUGH PROXY ===")
	log.Infof("[FLOW-3-PROXY] Flow ID: %d", flow.FlowID)
	log.Infof("[FLOW-3-PROXY] Device ID: '%s'", flow.DeviceID)
	log.Infof("[FLOW-3-PROXY] Connection: %s:%d -> %s:%d",
		flow.ClientIP.String(), flow.ClientPort, originalDst.String(), flow.OrigDstPort)

	// Try to use the proxy's HandleTunnelConnection method
	// Create context with device_id from flow (set via custom packet wrapping)
	ctx := context.Background()

	// Type assert to ProxyInterface
	if proxyHandler, ok := proxy.(ProxyInterface); ok {
		// Process connection through transparent proxy in a goroutine
		// This allows the keepAlive loop to continue processing more packets
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Errorf("[FLOW-3-PROXY] ERROR: Panic in flow %d processing: %v", flow.FlowID, r)
				}
				log.Infof("[FLOW-3-PROXY] Flow %d processing completed", flow.FlowID)
			}()

			// Process connection through transparent proxy
			// The device_id is stored in flow.DeviceID (from packet metadata)
			// HandleTunnelConnection will extract it from the TunnelConn wrapper
			log.Infof("[FLOW-3-PROXY] Calling HandleTunnelConnection for flow %d (device_id='%s')", flow.FlowID, flow.DeviceID)
			if err := proxyHandler.HandleTunnelConnection(ctx, flow.Conn, originalDst); err != nil {
				log.Errorf("[FLOW-3-PROXY] ERROR: HandleTunnelConnection failed for flow %d: %v", flow.FlowID, err)
			} else {
				log.Infof("[FLOW-3-PROXY] HandleTunnelConnection completed for flow %d", flow.FlowID)
			}

			// Don't clear processing flag here - it will be cleared when the flow is actually closed
			// For tunnel connections, HandleTunnelConnection may return quickly but the connection
			// stays open and continues receiving data. The processing flag prevents duplicate processing.
			// The flag will be cleared in TunnelConn.Close() when the flow is actually closed.
		}()
	} else {
		log.Errorf("[TUNNEL] Proxy does not implement ProxyInterface, cannot process flow %d", flow.FlowID)
		// Cleanup flow
		ts.flowsMux.Lock()
		delete(ts.flows, flow.FlowID)
		ts.flowsMux.Unlock()
	}
}

// sendTCPPacketResponse sends a TCP packet response back through the tunnel
func (ts *TunnelServer) sendTCPPacketResponse(tlsConn *tls.Conn, flowID uint32, packetData []byte) error {
	// Encode: [1 byte: msg_type = 0x04][4 bytes: flow_id][4 bytes: packet_length][packet_data]
	msgType := uint8(0x04) // MSG_TYPE_TCP_PACKET_INBOUND
	flowIDNet := make([]byte, 4)
	packetLenNet := make([]byte, 4)
	binary.BigEndian.PutUint32(flowIDNet, flowID)
	binary.BigEndian.PutUint32(packetLenNet, uint32(len(packetData)))

	// Total length: 1 + 4 + 4 + len(packetData) = 9 + len(packetData)
	totalLen := uint16(1 + 4 + 4 + len(packetData))

	// Validate total length doesn't exceed uint16 max
	if totalLen > 65535 {
		return fmt.Errorf("response packet too large: %d bytes (max: 65535)", len(packetData))
	}

	log.Infof("[TUNNEL] Sending response for flow %d: msg_type=0x%02x, total_len=%d, packet_len=%d",
		flowID, msgType, totalLen, len(packetData))

	// Format: [2 bytes: total_len][1 byte: msg_type][4 bytes: flow_id][4 bytes: packet_len][packet_data]
	messageSize := 2 + 1 + 4 + 4 + len(packetData)
	messageBuffer := make([]byte, messageSize)
	offset := 0

	// Write total_len (2 bytes, big endian)
	binary.BigEndian.PutUint16(messageBuffer[offset:], totalLen)
	offset += 2

	// Write msg_type (1 byte)
	messageBuffer[offset] = msgType
	offset += 1

	copy(messageBuffer[offset:], flowIDNet)
	offset += 4

	// Write packet_len (4 bytes, already in network byte order)
	copy(messageBuffer[offset:], packetLenNet)
	offset += 4

	// Write packet data
	if len(packetData) > 0 {
		copy(messageBuffer[offset:], packetData)
	}

	n, err := tlsConn.Write(messageBuffer)
	if err != nil {
		log.Errorf("[TUNNEL] Failed to write response message for flow %d: %v", flowID, err)
		return err
	}

	if n != messageSize {
		log.Errorf("[TUNNEL] Short write for flow %d: wrote %d/%d bytes", flowID, n, messageSize)
		return fmt.Errorf("short write: %d/%d bytes", n, messageSize)
	}

	// Log successful write
	log.Infof("[TUNNEL] Successfully wrote complete response packet for flow %d: %d bytes total (length=%d, type=%d, flow_id=%d, packet_len=%d, data=%d)",
		flowID, messageSize, totalLen, msgType, flowID, len(packetData), len(packetData))

	return nil
}

// TunnelConn implements net.Conn interface for tunnel flows
type TunnelConn struct {
	flow          *TunnelFlow
	server        *TunnelServer
	localAddr     net.Addr
	remoteAddr    net.Addr
	readDeadline  time.Time
	writeDeadline time.Time
	dataAvailable chan struct{}
	closed        bool
	closeMux      sync.Mutex
}

// NewTunnelConn creates a new tunnel connection
func NewTunnelConn(flow *TunnelFlow, server *TunnelServer) *TunnelConn {
	return &TunnelConn{
		flow:          flow,
		server:        server,
		dataAvailable: make(chan struct{}, 1),
		closed:        false,
	}
}

// GetDeviceID returns the device_id from the flow (set via custom packet wrapping)
func (tc *TunnelConn) GetDeviceID() string {
	if tc.flow != nil {
		return tc.flow.DeviceID
	}
	return ""
}

// SetLocalAddr sets the local address
func (tc *TunnelConn) SetLocalAddr(addr net.Addr) {
	tc.localAddr = addr
}

// SetRemoteAddr sets the remote address
func (tc *TunnelConn) SetRemoteAddr(addr net.Addr) {
	tc.remoteAddr = addr
}

// signalDataAvailable signals that data is available to read
// Safely handles closed channels
func (tc *TunnelConn) signalDataAvailable() {
	defer func() {
		// Recover from panic if channel is closed
		if r := recover(); r != nil {
			// Channel is closed, ignore
			log.Debugf("[TUNNEL] Cannot signal data available - channel is closed")
		}
	}()

	// Check if closed before sending
	tc.closeMux.Lock()
	closed := tc.closed
	tc.closeMux.Unlock()

	if closed {
		return
	}

	select {
	case tc.dataAvailable <- struct{}{}:
		// Successfully signaled
	default:
		// Channel buffer is full, receiver will get notified on next read
	}
}

// Read reads data from the tunnel flow's input buffer
func (tc *TunnelConn) Read(b []byte) (n int, err error) {
	tc.closeMux.Lock()
	closed := tc.closed
	tc.closeMux.Unlock()

	if closed {
		return 0, io.EOF
	}

	// Wait for data to be available or timeout
	for {
		tc.flow.InputMux.Lock()
		if tc.flow.InputBuffer.Len() > 0 {
			n, err = tc.flow.InputBuffer.Read(b)
			tc.flow.InputMux.Unlock()
			return n, err
		}
		tc.flow.InputMux.Unlock()

		// Check deadline
		if !tc.readDeadline.IsZero() && time.Now().After(tc.readDeadline) {
			return 0, fmt.Errorf("read deadline exceeded")
		}

		// Wait for data or timeout
		timeout := time.Second
		if !tc.readDeadline.IsZero() {
			timeout = time.Until(tc.readDeadline)
			if timeout <= 0 {
				return 0, fmt.Errorf("read deadline exceeded")
			}
		}

		select {
		case <-tc.dataAvailable:
			// Data available, try reading again
			continue
		case <-time.After(timeout):
			return 0, fmt.Errorf("read timeout")
		}
	}
}

// Write writes data to the tunnel flow's output buffer
func (tc *TunnelConn) Write(b []byte) (n int, err error) {
	tc.closeMux.Lock()
	closed := tc.closed
	tc.closeMux.Unlock()

	if closed {
		return 0, io.ErrClosedPipe
	}

	// Check deadline
	if !tc.writeDeadline.IsZero() && time.Now().After(tc.writeDeadline) {
		return 0, fmt.Errorf("write deadline exceeded")
	}

	// Write to output buffer
	tc.flow.OutputMux.Lock()
	n, err = tc.flow.OutputBuffer.Write(b)
	tc.flow.OutputMux.Unlock()

	// Convert output buffer to IP packet and send through tunnel
	if n > 0 {
		go tc.sendOutputBuffer()
	}

	return n, err
}

// sendOutputBuffer sends the output buffer as IP packet through tunnel
func (tc *TunnelConn) sendOutputBuffer() {
	tc.flow.OutputMux.Lock()
	if tc.flow.OutputBuffer.Len() == 0 {
		tc.flow.OutputMux.Unlock()
		return
	}

	// Copy buffer data
	tcpPayload := make([]byte, tc.flow.OutputBuffer.Len())
	copy(tcpPayload, tc.flow.OutputBuffer.Bytes())
	tc.flow.OutputBuffer.Reset()
	tc.flow.OutputMux.Unlock()

	// Convert TCP payload to IP packet
	ipPacket, err := tc.buildIPPacket(tcpPayload)
	if err != nil {
		log.Errorf("[TUNNEL] Failed to build IP packet: %v", err)
		return
	}

	// Send through tunnel
	log.Infof("[FLOW-8-RESPONSE] === SENDING RESPONSE THROUGH TUNNEL ===")
	log.Infof("[FLOW-8-RESPONSE] Flow ID: %d", tc.flow.FlowID)
	log.Infof("[FLOW-8-RESPONSE] Device ID: '%s'", tc.flow.DeviceID)
	log.Infof("[FLOW-8-RESPONSE] Response packet size: %d bytes", len(ipPacket))
	if err := tc.server.sendTCPPacketResponse(tc.flow.TLSConn, tc.flow.FlowID, ipPacket); err != nil {
		log.Errorf("[FLOW-8-RESPONSE] ERROR: Failed to send response packet for flow %d: %v", tc.flow.FlowID, err)
	} else {
		log.Infof("[FLOW-8-RESPONSE] Successfully sent response packet for flow %d: %d bytes", tc.flow.FlowID, len(ipPacket))
	}
}

// buildSYNACKPacket builds a SYN-ACK response packet for a SYN request
func (ts *TunnelServer) buildSYNACKPacket(flow *TunnelFlow, synHeader *TCPHeaderInfo) ([]byte, error) {
	// Build a minimal SYN-ACK packet (40 bytes: 20 IP + 20 TCP, no options)
	ipPacket := make([]byte, 40)

	// IP header (20 bytes)
	ipPacket[0] = 0x45                            // Version 4, IHL 5 (20 bytes)
	ipPacket[1] = 0x00                            // TOS
	binary.BigEndian.PutUint16(ipPacket[2:4], 40) // Total length: 40 bytes
	ipPacket[4] = 0x00                            // Identification
	ipPacket[5] = 0x00
	ipPacket[6] = 0x40 // Flags: Don't Fragment
	ipPacket[7] = 0x00 // Fragment offset
	ipPacket[8] = 64   // TTL
	ipPacket[9] = 6    // Protocol: TCP
	// Checksum will be calculated later
	// Source = original destination (server), Dest = client
	binary.BigEndian.PutUint32(ipPacket[12:16], binary.BigEndian.Uint32(flow.OrigDstIP.To4()))
	binary.BigEndian.PutUint32(ipPacket[16:20], binary.BigEndian.Uint32(flow.ClientIP.To4()))

	// TCP header (20 bytes)
	tcpStart := 20
	// Source port = orig_dst_port, Dest port = client_port
	binary.BigEndian.PutUint16(ipPacket[tcpStart:tcpStart+2], flow.OrigDstPort)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+2:tcpStart+4], flow.ClientPort)

	// Get TCP state info
	flow.CloseMux.Lock()
	seqNum := flow.ResponseSeq
	flow.CloseMux.Unlock()

	// Sequence number (server's ISN)
	binary.BigEndian.PutUint32(ipPacket[tcpStart+4:tcpStart+8], seqNum)
	// ACK number (client's SEQ + 1, since SYN consumes 1 byte)
	binary.BigEndian.PutUint32(ipPacket[tcpStart+8:tcpStart+12], synHeader.SeqNum+1)

	// Data offset (5 = 20 bytes header, no options)
	ipPacket[tcpStart+12] = 0x50 // Data offset = 5 (20 bytes), reserved = 0

	// TCP flags: SYN (0x02) + ACK (0x10) = 0x12
	ipPacket[tcpStart+13] = 0x12

	// Window size (65535 = max)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+14:tcpStart+16], 65535)

	// TCP checksum (will be calculated after)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+16:tcpStart+18], 0)

	// Urgent pointer
	binary.BigEndian.PutUint16(ipPacket[tcpStart+18:tcpStart+20], 0)

	// Calculate TCP checksum (pseudo-header + TCP header)
	tcpChecksum := calculateTCPChecksum(
		flow.OrigDstIP.To4(),
		flow.ClientIP.To4(),
		ipPacket[tcpStart:],
	)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+16:tcpStart+18], tcpChecksum)

	// Calculate IP checksum
	ipChecksum := calculateIPChecksum(ipPacket[0:20])
	binary.BigEndian.PutUint16(ipPacket[10:12], ipChecksum)

	log.Infof("[FLOW-2-SERVER] Built SYN-ACK packet: seq=%d, ack=%d", seqNum, synHeader.SeqNum+1)
	return ipPacket, nil
}

// buildIPPacket builds an IP packet from TCP payload
func (tc *TunnelConn) buildIPPacket(tcpPayload []byte) ([]byte, error) {
	// Build a minimal IP packet with TCP payload
	// IP header (20 bytes) + TCP header (20 bytes minimum) + payload

	// For now, we'll create a simplified IP packet
	// In a real implementation, we'd need to:
	// - Reconstruct proper IP header with correct checksums
	// - Reconstruct TCP header with correct sequence numbers
	// - Handle TCP flags properly

	// This is a placeholder - we'll need to store the original IP/TCP headers
	// and reconstruct them with updated payload

	// For testing, let's create a minimal valid IP packet
	ipPacket := make([]byte, 20+20+len(tcpPayload))

	// IP header
	ipPacket[0] = 0x45 // Version 4, IHL 5 (20 bytes)
	ipPacket[1] = 0x00 // TOS
	totalLen := uint16(20 + 20 + len(tcpPayload))
	binary.BigEndian.PutUint16(ipPacket[2:4], totalLen)
	ipPacket[4] = 0x00 // Identification
	ipPacket[5] = 0x00
	ipPacket[6] = 0x40 // Flags: Don't Fragment
	ipPacket[7] = 0x00 // Fragment offset
	ipPacket[8] = 64   // TTL
	ipPacket[9] = 6    // Protocol: TCP
	// Checksum will be calculated later
	binary.BigEndian.PutUint32(ipPacket[12:16], binary.BigEndian.Uint32(tc.flow.OrigDstIP.To4())) // Source = orig_dst (server)
	binary.BigEndian.PutUint32(ipPacket[16:20], binary.BigEndian.Uint32(tc.flow.ClientIP.To4()))  // Dest = client

	// TCP header (20 bytes minimum)
	tcpStart := 20
	// Source port = orig_dst_port, Dest port = client_port
	binary.BigEndian.PutUint16(ipPacket[tcpStart:tcpStart+2], tc.flow.OrigDstPort)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+2:tcpStart+4], tc.flow.ClientPort)

	// Get TCP state info
	tc.flow.CloseMux.Lock()
	seqNum := tc.flow.ResponseSeq
	ackNum := tc.flow.ResponseAck
	tc.flow.CloseMux.Unlock()

	// Sequence number
	binary.BigEndian.PutUint32(ipPacket[tcpStart+4:tcpStart+8], seqNum)
	// ACK number (set if we have data to ACK)
	if ackNum > 0 {
		binary.BigEndian.PutUint32(ipPacket[tcpStart+8:tcpStart+12], ackNum)
	} else {
		binary.BigEndian.PutUint32(ipPacket[tcpStart+8:tcpStart+12], 0)
	}

	// Data offset (5 = 20 bytes header, no options)
	ipPacket[tcpStart+12] = 0x50 // Data offset = 5 (20 bytes), reserved = 0

	// TCP flags: ACK and PSH set for data packets
	flags := uint8(0x18) // ACK (0x10) + PSH (0x08)
	if len(tcpPayload) == 0 {
		flags = 0x10 // Just ACK for empty packets
	}
	ipPacket[tcpStart+13] = flags

	// Window size (65535 = max)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+14:tcpStart+16], 65535)

	// TCP checksum (will be calculated after)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+16:tcpStart+18], 0)

	// Urgent pointer
	binary.BigEndian.PutUint16(ipPacket[tcpStart+18:tcpStart+20], 0)

	// TCP payload
	copy(ipPacket[tcpStart+20:], tcpPayload)

	// Calculate TCP checksum (pseudo-header + TCP header + data)
	tcpChecksum := calculateTCPChecksum(
		tc.flow.OrigDstIP.To4(),
		tc.flow.ClientIP.To4(),
		ipPacket[tcpStart:],
	)
	binary.BigEndian.PutUint16(ipPacket[tcpStart+16:tcpStart+18], tcpChecksum)

	// Update sequence number for next packet
	tc.flow.CloseMux.Lock()
	tc.flow.ResponseSeq += uint32(len(tcpPayload))
	tc.flow.CloseMux.Unlock()

	// Calculate IP checksum
	ipChecksum := calculateIPChecksum(ipPacket[0:20])
	binary.BigEndian.PutUint16(ipPacket[10:12], ipChecksum)

	return ipPacket, nil
}

// calculateIPChecksum calculates IP header checksum
func calculateIPChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// calculateTCPChecksum calculates TCP checksum (including pseudo-header)
func calculateTCPChecksum(srcIP, dstIP net.IP, tcpSegment []byte) uint16 {
	var sum uint32

	// Pseudo-header: src IP (4 bytes) + dst IP (4 bytes) + zero (1 byte) + protocol (1 byte) + TCP length (2 bytes)
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(6) // Protocol: TCP
	sum += uint32(len(tcpSegment))

	// TCP segment (header + data)
	for i := 0; i < len(tcpSegment); i += 2 {
		if i+1 < len(tcpSegment) {
			sum += uint32(binary.BigEndian.Uint16(tcpSegment[i:]))
		} else {
			sum += uint32(tcpSegment[i]) << 8
		}
	}

	// Fold carry bits
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}

	return ^uint16(sum)
}

// Close closes the tunnel connection
// Note: This doesn't close the underlying TLS connection, just marks this flow as closed
func (tc *TunnelConn) Close() error {
	tc.closeMux.Lock()
	defer tc.closeMux.Unlock()

	if tc.closed {
		return nil
	}

	tc.closed = true
	tc.flow.CloseMux.Lock()
	tc.flow.Closed = true
	tc.flow.CloseMux.Unlock()

	// Clear processing flag when connection closes
	tc.flow.ProcessingMux.Lock()
	tc.flow.Processing = false
	tc.flow.ProcessingMux.Unlock()
	log.Debugf("[TUNNEL] Flow %d processing flag cleared (connection closed)", tc.flow.FlowID)

	// Delete flow from map
	tc.server.flowsMux.Lock()
	delete(tc.server.flows, tc.flow.FlowID)
	tc.server.flowsMux.Unlock()
	log.Debugf("[TUNNEL] Deleted flow %d from map", tc.flow.FlowID)

	// Don't close the channel if it's already closed
	select {
	case <-tc.dataAvailable:
		// Already closed
	default:
		close(tc.dataAvailable)
	}
	return nil
}

// LocalAddr returns the local address
func (tc *TunnelConn) LocalAddr() net.Addr {
	return tc.localAddr
}

// RemoteAddr returns the remote address
func (tc *TunnelConn) RemoteAddr() net.Addr {
	return tc.remoteAddr
}

// SetDeadline sets read and write deadlines
func (tc *TunnelConn) SetDeadline(t time.Time) error {
	tc.readDeadline = t
	tc.writeDeadline = t
	return nil
}

// SetReadDeadline sets read deadline
func (tc *TunnelConn) SetReadDeadline(t time.Time) error {
	tc.readDeadline = t
	return nil
}

// SetWriteDeadline sets write deadline
func (tc *TunnelConn) SetWriteDeadline(t time.Time) error {
	tc.writeDeadline = t
	return nil
}

// TunnelOriginalDestination implements OriginalDestination for tunnel connections
type TunnelOriginalDestination struct {
	originalDst *net.TCPAddr
}

// GetOriginalDestination returns the original destination
func (t *TunnelOriginalDestination) GetOriginalDestination(conn net.Conn) (*net.TCPAddr, error) {
	return t.originalDst, nil
}

// GetOriginalDestinationUDP returns original destination for UDP (not used)
func (t *TunnelOriginalDestination) GetOriginalDestinationUDP(conn *net.UDPConn, clientAddr *net.UDPAddr) (*net.UDPAddr, error) {
	return nil, fmt.Errorf("UDP not supported for tunnel")
}

// GetDeviceConnection returns the connection for a device
func (ts *TunnelServer) GetDeviceConnection(deviceID string) *DeviceConnection {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()
	return ts.devices[deviceID]
}
