package serverConfig

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"

	log "github.com/sirupsen/logrus"
)

// DeviceConnection represents an authenticated device connection
type DeviceConnection struct {
	DeviceID        string
	Conn            net.Conn
	TLSConn         *tls.Conn
	IsAuthenticated bool
}

// TunnelServer handles TLS connections from devices
type TunnelServer struct {
	listener   net.Listener
	devices    map[string]*DeviceConnection // device_id -> connection
	devicesMux sync.RWMutex
	tlsConfig  *tls.Config
}

// Message types
const (
	MsgTypeHello = 0x01
	MsgTypeACK   = 0x02
	MsgTypeError = 0x05
)

// HelloMessage represents HELLO message from device
type HelloMessage struct {
	MsgType  string `json:"msg_type"`
	DeviceID string `json:"device_id"`
}

// ACKMessage represents ACK response to device
type ACKMessage struct {
	MsgType string `json:"msg_type"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// NewTunnelServer creates a new tunnel server
func NewTunnelServer(tlsConfig *tls.Config) *TunnelServer {
	return &TunnelServer{
		devices:   make(map[string]*DeviceConnection),
		tlsConfig: tlsConfig,
	}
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
	for {
		conn, err := ts.listener.Accept()
		if err != nil {
			log.Errorf("[TUNNEL] Failed to accept connection: %v", err)
			continue
		}

		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			log.Errorf("[TUNNEL] Connection is not TLS")
			conn.Close()
			continue
		}

		// Handle each connection in a goroutine
		go ts.handleConnection(tlsConn)
	}
}

// handleConnection handles a single device connection
func (ts *TunnelServer) handleConnection(tlsConn *tls.Conn) {
	defer tlsConn.Close()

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

	// Store authenticated connection
	deviceConn := &DeviceConnection{
		DeviceID:        hello.DeviceID,
		Conn:            tlsConn,
		TLSConn:         tlsConn,
		IsAuthenticated: true,
	}

	ts.devicesMux.Lock()
	// Close existing connection if device reconnects
	if oldConn, exists := ts.devices[hello.DeviceID]; exists {
		log.Warnf("[TUNNEL] Device %s reconnected, closing old connection", hello.DeviceID)
		oldConn.TLSConn.Close()
	}
	ts.devices[hello.DeviceID] = deviceConn
	ts.devicesMux.Unlock()

	log.Infof("[TUNNEL] Device %s authenticated and tunnel established", hello.DeviceID)

	// Keep connection alive and wait for TCP packets (will be implemented in next steps)
	// For now, just keep the connection open
	ts.keepAlive(tlsConn, hello.DeviceID)
}

// authenticateDevice authenticates a device (static for now)
func (ts *TunnelServer) authenticateDevice(deviceID string) bool {
	// Static authentication - accept only this device_id
	allowedDeviceID := "asdfg-1234-12345-123asd"
	return deviceID == allowedDeviceID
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

// keepAlive keeps the connection alive (will handle packets in next steps)
func (ts *TunnelServer) keepAlive(tlsConn *tls.Conn, deviceID string) {
	buffer := make([]byte, 4096)
	for {
		// For now, just keep reading to detect disconnection
		// In next steps, we'll process TCP packets here
		_, err := tlsConn.Read(buffer)
		if err != nil {
			if err != io.EOF {
				log.Errorf("[TUNNEL] Error reading from device %s: %v", deviceID, err)
			}
			break
		}
		// TODO: Process TCP packets in next steps
	}

	// Remove device from map when connection closes
	ts.devicesMux.Lock()
	delete(ts.devices, deviceID)
	ts.devicesMux.Unlock()
	log.Infof("[TUNNEL] Device %s disconnected", deviceID)
}

// GetDeviceConnection returns the connection for a device
func (ts *TunnelServer) GetDeviceConnection(deviceID string) *DeviceConnection {
	ts.devicesMux.RLock()
	defer ts.devicesMux.RUnlock()
	return ts.devices[deviceID]
}
