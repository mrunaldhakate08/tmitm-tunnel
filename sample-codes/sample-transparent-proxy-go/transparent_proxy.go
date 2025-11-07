package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ConnectionState represents the current state of the underlying socket
type ConnectionState uint8

const (
	StateClosed ConnectionState = iota
	StateCanRead
	StateCanWrite
	StateOpen = StateCanRead | StateCanWrite
)

// TransportProtocol represents the connection protocol
type TransportProtocol string

const (
	TransportTCP TransportProtocol = "tcp"
	TransportUDP TransportProtocol = "udp"
)

// Address represents a network address (host, port)
type Address struct {
	Host string
	Port int
}

// String returns the address as "host:port"
func (a Address) String() string {
	return fmt.Sprintf("%s:%d", a.Host, a.Port)
}

// Connection represents base connection metadata
// This is similar to the Python Connection base class
type Connection struct {
	// Connection identification
	ID string

	// Network addresses
	PeerName *Address // Remote's (ip, port) tuple
	SockName *Address // Local (ip, port) tuple

	// Connection state
	State ConnectionState

	// Transport protocol
	TransportProtocol TransportProtocol

	// Error information
	Error string

	// TLS information
	TLS             bool
	CertificateList []*tls.Certificate
	ALPN            []byte
	ALPNOffers      [][]byte
	Cipher          string
	CipherList      []string
	TLSVersion      string
	SNI             string

	// Timestamps
	TimestampStart    *time.Time
	TimestampEnd      *time.Time
	TimestampTLSSetup *time.Time
}

// Connected returns true if the connection state is OPEN
func (c *Connection) Connected() bool {
	return c.State == StateOpen
}

// TLSEstablished returns true if TLS has been established
func (c *Connection) TLSEstablished() bool {
	return c.TimestampTLSSetup != nil
}

// Client represents a connection between a client and the proxy
// Similar to the Python Client class
type Client struct {
	Connection

	// Client-specific fields
	MitmCert *tls.Certificate

	// Proxy mode (for transparent mode, this would be "transparent")
	ProxyMode string

	// TimestampStart is set when TCP SYN is received
	TimestampStart time.Time
}

// NewClient creates a new client connection
func NewClient(peerAddr, sockAddr *Address) *Client {
	now := time.Now()
	return &Client{
		Connection: Connection{
			ID:                generateID(),
			PeerName:          peerAddr,
			SockName:          sockAddr,
			State:             StateClosed,
			TransportProtocol: TransportTCP,
			TimestampStart:    &now,
		},
		TimestampStart: now,
	}
}

// Server represents a connection between the proxy and an upstream server
// Similar to the Python Server class
type Server struct {
	Connection

	// Server address (can be domain or IP)
	Address *Address

	// Resolved peer address (IP, port) - set during connection establishment
	PeerName *Address

	// Timestamp when TCP connection setup started
	TimestampTCPSetup *time.Time
}

// NewServer creates a new server connection
func NewServer() *Server {
	return &Server{
		Connection: Connection{
			ID:                generateID(),
			TransportProtocol: TransportTCP,
			State:             StateClosed,
		},
	}
}

// Context represents the proxy context for a connection
// Similar to mitmproxy.proxy.context.Context
type Context struct {
	Client  *Client
	Server  *Server
	Options *Options
	Layers  []Layer
}

// NewContext creates a new proxy context
func NewContext(client *Client, options *Options) *Context {
	return &Context{
		Client:  client,
		Server:  NewServer(),
		Options: options,
		Layers:  make([]Layer, 0),
	}
}

// Options represents proxy configuration options
type Options struct {
	ConnectionStrategy string
	KeepHostHeader     bool
}

// Layer represents a protocol layer in the proxy stack
// Similar to mitmproxy.proxy.layer.Layer
type Layer interface {
	HandleEvent(ctx context.Context, event Event) error
}

// Event represents an event in the proxy layer
type Event interface {
	Type() EventType
}

type EventType int

const (
	EventStart EventType = iota
	EventDataReceived
	EventConnectionClosed
)

// StartEvent indicates a connection has started
type StartEvent struct{}

func (e StartEvent) Type() EventType { return EventStart }

// DataReceivedEvent indicates data has been received
type DataReceivedEvent struct {
	Connection *Connection
	Data       []byte
}

func (e DataReceivedEvent) Type() EventType { return EventDataReceived }

// ConnectionClosedEvent indicates a connection has been closed
type ConnectionClosedEvent struct {
	Connection *Connection
}

func (e ConnectionClosedEvent) Type() EventType { return EventConnectionClosed }

// TransparentProxyLayer handles transparent proxy mode
// Similar to mitmproxy.proxy.layers.modes.TransparentProxy
type TransparentProxyLayer struct {
	ctx        *Context
	childLayer Layer
	serverConn net.Conn
	clientConn net.Conn
	mu         sync.RWMutex
}

// NewTransparentProxyLayer creates a new transparent proxy layer
func NewTransparentProxyLayer(ctx *Context) *TransparentProxyLayer {
	return &TransparentProxyLayer{
		ctx: ctx,
	}
}

// HandleEvent handles events in transparent proxy mode
func (t *TransparentProxyLayer) HandleEvent(ctx context.Context, event Event) error {
	connID := t.ctx.Client.ID[:8]

	switch e := event.(type) {
	case StartEvent:
		log.Printf("[LAYER:TRANSPARENT:%s] Start event received", connID)
		return t.handleStart(ctx)
	case DataReceivedEvent:
		if t.childLayer != nil {
			log.Printf("[LAYER:TRANSPARENT:%s] Forwarding %d bytes to child layer", connID, len(e.Data))
			return t.childLayer.HandleEvent(ctx, e)
		}
		log.Printf("[LAYER:TRANSPARENT:%s] WARNING: Data received but no child layer available", connID)
	case ConnectionClosedEvent:
		if t.childLayer != nil {
			log.Printf("[LAYER:TRANSPARENT:%s] Connection closed event - forwarding to child layer", connID)
			return t.childLayer.HandleEvent(ctx, e)
		}
		log.Printf("[LAYER:TRANSPARENT:%s] Connection closed", connID)
	}
	return nil
}

func (t *TransparentProxyLayer) handleStart(ctx context.Context) error {
	connID := t.ctx.Client.ID[:8]

	if t.ctx.Server.Address == nil {
		log.Printf("[LAYER:TRANSPARENT:%s] ERROR: No server address set for transparent mode", connID)
		return errors.New("no server address set for transparent mode")
	}

	log.Printf("[LAYER:TRANSPARENT:%s] Initializing transparent proxy layer - Target: %s",
		connID, t.ctx.Server.Address)

	// Set up the next layer (e.g., HTTP layer)
	t.childLayer = NewHTTPLayer(t.ctx)
	log.Printf("[LAYER:TRANSPARENT:%s] Child layer (HTTP) created", connID)

	// Start the child layer
	if err := t.childLayer.HandleEvent(ctx, StartEvent{}); err != nil {
		log.Printf("[LAYER:TRANSPARENT:%s] ERROR: Failed to start child layer: %v", connID, err)
		return err
	}

	log.Printf("[LAYER:TRANSPARENT:%s] Transparent proxy layer initialized successfully", connID)
	return nil
}

// SetConnections sets the client and server connections for bidirectional forwarding
func (t *TransparentProxyLayer) SetConnections(clientConn, serverConn net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clientConn = clientConn
	t.serverConn = serverConn
}

// HTTPLayer handles HTTP protocol layer
type HTTPLayer struct {
	ctx *Context
}

func NewHTTPLayer(ctx *Context) *HTTPLayer {
	return &HTTPLayer{ctx: ctx}
}

func (h *HTTPLayer) HandleEvent(ctx context.Context, event Event) error {
	connID := h.ctx.Client.ID[:8]

	switch e := event.(type) {
	case StartEvent:
		log.Printf("[LAYER:HTTP:%s] HTTP layer started", connID)
	case DataReceivedEvent:
		log.Printf("[LAYER:HTTP:%s] HTTP data received: %d bytes", connID, len(e.Data))
		// Try to parse HTTP request line if available
		if len(e.Data) > 0 {
			// Look for HTTP method (GET, POST, etc.)
			dataStr := string(e.Data)
			if len(dataStr) > 20 {
				// Log first line which typically contains method and path
				firstLineEnd := 0
				for i := 0; i < len(dataStr) && i < 200; i++ {
					if dataStr[i] == '\n' {
						firstLineEnd = i
						break
					}
				}
				if firstLineEnd > 0 {
					log.Printf("[LAYER:HTTP:%s] HTTP request line: %q", connID, dataStr[:firstLineEnd])
				}
			}
		}
		// Note: Data forwarding is handled by the connection handler
	case ConnectionClosedEvent:
		log.Printf("[LAYER:HTTP:%s] HTTP connection closed", connID)
	}
	return nil
}

// OriginalDestination retrieves the original destination address for a transparent proxy connection
// This is platform-specific and similar to platform.original_addr in Python
type OriginalDestination interface {
	GetOriginalDestination(conn net.Conn) (*Address, error)
}

// LinuxOriginalDestination implements original destination retrieval for Linux
// Uses SO_ORIGINAL_DST socket option (similar to platform/linux.py)
type LinuxOriginalDestination struct{}

func (l *LinuxOriginalDestination) GetOriginalDestination(conn net.Conn) (*Address, error) {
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

	log.Printf("[ORIG_DST] Socket address type: %T", sockAddr)

	// SO_ORIGINAL_DST constant for Linux
	const SO_ORIGINAL_DST = 80
	const SOL_IP = 0
	const SOL_IPV6 = 41

	var addr *Address

	// Check if IPv4 or IPv6 based on socket address
	switch sockAddr.(type) {
	case *syscall.SockaddrInet4:
		log.Printf("[ORIG_DST] Detected IPv4 socket, retrieving original destination via SO_ORIGINAL_DST")
		// IPv4 original destination
		buf := make([]byte, 16)
		optlen := uint32(len(buf))

		// Use syscall.Syscall6 for getsockopt
		// getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen)
		// syscall number for getsockopt is 55 on Linux x86_64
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
			log.Printf("[ORIG_DST] ERROR: Failed to get SO_ORIGINAL_DST (IPv4): %v", errno)
			return nil, fmt.Errorf("failed to get SO_ORIGINAL_DST: %v", errno)
		}

		// Parse the result: struct sockaddr_in format
		// Skip first 2 bytes (family), then port (2 bytes), then IP (4 bytes)
		port := binary.BigEndian.Uint16(buf[2:4])
		ip := net.IP(buf[4:8])

		addr = &Address{
			Host: ip.String(),
			Port: int(port),
		}

		log.Printf("[ORIG_DST] IPv4 original destination retrieved: %s:%d", addr.Host, addr.Port)

	case *syscall.SockaddrInet6:
		log.Printf("[ORIG_DST] Detected IPv6 socket, retrieving original destination via SO_ORIGINAL_DST")
		// IPv6 original destination
		buf := make([]byte, 28)
		optlen := uint32(len(buf))

		// Use syscall.Syscall6 for getsockopt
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
			log.Printf("[ORIG_DST] ERROR: Failed to get SO_ORIGINAL_DST (IPv6): %v", errno)
			return nil, fmt.Errorf("failed to get SO_ORIGINAL_DST (IPv6): %v", errno)
		}

		// Parse the result: struct sockaddr_in6 format
		port := binary.BigEndian.Uint16(buf[2:4])
		ip := net.IP(buf[8:24])

		addr = &Address{
			Host: ip.String(),
			Port: int(port),
		}

		log.Printf("[ORIG_DST] IPv6 original destination retrieved: [%s]:%d", addr.Host, addr.Port)

	default:
		log.Printf("[ORIG_DST] ERROR: Unsupported socket address type: %T", sockAddr)
		return nil, errors.New("unsupported socket address type")
	}

	return addr, nil
}

// TransparentProxyServer handles transparent proxy connections
// Similar to the transparent mode handling in proxy/mode_servers.py
type TransparentProxyServer struct {
	listener    net.Listener
	options     *Options
	originalDst OriginalDestination
	handler     *ConnectionHandler
	mu          sync.RWMutex
}

// NewTransparentProxyServer creates a new transparent proxy server
func NewTransparentProxyServer(addr string, options *Options) (*TransparentProxyServer, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen: %w", err)
	}

	// Detect platform and use appropriate original destination getter
	var originalDst OriginalDestination
	// For Linux
	originalDst = &LinuxOriginalDestination{}

	return &TransparentProxyServer{
		listener:    listener,
		options:     options,
		originalDst: originalDst,
		handler:     NewConnectionHandler(),
	}, nil
}

// Serve starts accepting connections
func (s *TransparentProxyServer) Serve(ctx context.Context) error {
	log.Printf("[SERVER] Transparent proxy server starting on %s", s.listener.Addr())
	log.Printf("[SERVER] Ready to accept connections in transparent mode")

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				log.Printf("[SERVER] Server shutting down: %v", ctx.Err())
				return ctx.Err()
			default:
				log.Printf("[SERVER] Failed to accept connection: %v", err)
				continue
			}
		}

		log.Printf("[SERVER] New connection accepted from %s", conn.RemoteAddr())

		// Handle each connection in a goroutine
		go s.handleConnection(ctx, conn)
	}
}

// handleConnection handles a single transparent proxy connection
// Similar to ServerInstance.handle_stream in proxy/mode_servers.py
func (s *TransparentProxyServer) handleConnection(ctx context.Context, conn net.Conn) {
	defer func() {
		conn.Close()
		log.Printf("[CONN] Connection closed")
	}()

	// Get client address information
	peerAddr := conn.RemoteAddr()
	sockAddr := conn.LocalAddr()

	peer, _ := parseAddr(peerAddr.String())
	sock, _ := parseAddr(sockAddr.String())

	// Create client connection
	client := NewClient(peer, sock)

	log.Printf("[CONN:%s] Client connection established - Client: %s -> Local: %s",
		client.ID[:8], client.PeerName, client.SockName)

	// Create context
	proxyCtx := NewContext(client, s.options)

	// Get original destination for transparent mode
	// This is the key feature of transparent mode
	log.Printf("[CONN:%s] Retrieving original destination for transparent mode...", client.ID[:8])
	originalDst, err := s.originalDst.GetOriginalDestination(conn)
	if err != nil {
		log.Printf("[CONN:%s] WARNING: SO_ORIGINAL_DST not available (expected for WinDivert traffic): %v", client.ID[:8], err)
		log.Printf("[CONN:%s] Will extract destination from connection data (TLS SNI or HTTP Host header)", client.ID[:8])

		// For WinDivert traffic, SO_ORIGINAL_DST won't be set
		// We'll need to peek at the connection to extract the destination
		// For HTTPS, we'll extract SNI from the TLS handshake
		// For HTTP, we'll extract from the Host header

		// Set a placeholder that will be updated when we read the first data
		// We'll use the local port as a hint (443 = HTTPS, 80 = HTTP)
		localAddr := conn.LocalAddr()
		var defaultPort int
		if localAddr != nil {
			_, localPortStr, parseErr := net.SplitHostPort(localAddr.String())
			if parseErr == nil {
				fmt.Sscanf(localPortStr, "%d", &defaultPort)
			}
		}

		// We'll set this to nil initially and extract it from the first data packet
		// The connection handler will update this when it reads the SNI or Host header
		originalDst = nil
		log.Printf("[CONN:%s] Destination will be extracted from first data packet (port hint: %d)", client.ID[:8], defaultPort)
	} else {
		log.Printf("[CONN:%s] Original destination retrieved via SO_ORIGINAL_DST: %s", client.ID[:8], originalDst)
	}

	// Set the original destination as both client's sockname and server's address
	// This matches the behavior in proxy/mode_servers.py lines 208-209
	if originalDst != nil {
		proxyCtx.Client.SockName = originalDst
		proxyCtx.Server.Address = originalDst
		log.Printf("[CONN:%s] Destination set: %s", client.ID[:8], originalDst)
	} else {
		// For WinDivert, we'll extract destination from the first data packet
		// Use the local port as a hint for the protocol
		localAddr := conn.LocalAddr()
		if localAddr != nil {
			_, localPortStr, _ := net.SplitHostPort(localAddr.String())
			var localPort int
			fmt.Sscanf(localPortStr, "%d", &localPort)
			proxyCtx.Server.Address = &Address{
				Host: "", // Will be extracted from SNI or Host header
				Port: localPort,
			}
			log.Printf("[CONN:%s] Destination not yet known, will extract from first packet (port: %d)", client.ID[:8], localPort)
		}
	}

	// Set connection state to open
	proxyCtx.Client.State = StateOpen

	if originalDst != nil {
		log.Printf("[CONN:%s] Transparent proxy setup complete - Target: %s:%d",
			client.ID[:8], originalDst.Host, originalDst.Port)
	} else if proxyCtx.Server.Address != nil {
		log.Printf("[CONN:%s] Transparent proxy setup complete - Target will be extracted from data (port: %d)",
			client.ID[:8], proxyCtx.Server.Address.Port)
	}

	// Create transparent proxy layer
	transparentLayer := NewTransparentProxyLayer(proxyCtx)
	proxyCtx.Layers = append(proxyCtx.Layers, transparentLayer)

	// Handle the connection
	if err := s.handler.HandleClient(ctx, proxyCtx, conn); err != nil {
		log.Printf("[CONN:%s] ERROR: Error handling client: %v", client.ID[:8], err)
		return
	}

	log.Printf("[CONN:%s] Connection handling completed", client.ID[:8])
}

// ConnectionHandler manages the connection lifecycle
type ConnectionHandler struct {
	connections sync.Map
}

func NewConnectionHandler() *ConnectionHandler {
	return &ConnectionHandler{}
}

// HandleClient handles client connections through the proxy layers
func (h *ConnectionHandler) HandleClient(ctx context.Context, proxyCtx *Context, clientConn net.Conn) error {
	connID := proxyCtx.Client.ID[:8]

	// Register connection
	h.connections.Store(proxyCtx.Client.ID, clientConn)
	log.Printf("[HANDLER:%s] Connection registered, starting event handling", connID)

	// If destination is not set (WinDivert case), we need to peek at the first data
	// to extract SNI (for HTTPS) or Host header (for HTTP)
	if proxyCtx.Server.Address == nil || proxyCtx.Server.Address.Host == "" {
		log.Printf("[HANDLER:%s] Destination not set, will extract from first data packet", connID)

		// Peek at the first bytes to determine destination
		peekBuf := make([]byte, 4096)
		clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := clientConn.Read(peekBuf)
		clientConn.SetReadDeadline(time.Time{}) // Clear deadline

		if err != nil {
			log.Printf("[HANDLER:%s] ERROR: Failed to read initial data: %v", connID, err)
			return fmt.Errorf("failed to read initial data: %w", err)
		}

		if n == 0 {
			return errors.New("no data received from client")
		}

		// Try to extract destination
		destination := extractDestinationFromData(peekBuf[:n], proxyCtx.Server.Address)
		if destination == nil {
			log.Printf("[HANDLER:%s] ERROR: Could not extract destination from data", connID)
			return errors.New("could not extract destination from connection data")
		}

		proxyCtx.Server.Address = destination
		log.Printf("[HANDLER:%s] Extracted destination: %s:%d", connID, destination.Host, destination.Port)

		// We need to write the data back or use a tee/buffer approach
		// For now, we'll handle it in the forwarding loop
		// Store the peeked data to be forwarded later
		peekedData := make([]byte, n)
		copy(peekedData, peekBuf[:n])

		// Connect to server first, then forward the peeked data
		serverAddr := fmt.Sprintf("%s:%d", destination.Host, destination.Port)
		log.Printf("[HANDLER:%s] Connecting to upstream server: %s (from client %s)", connID, serverAddr, proxyCtx.Client.PeerName)

		dialer := &net.Dialer{
			Timeout: 10 * time.Second,
		}

		serverConn, err := dialer.Dial("tcp", serverAddr)
		if err != nil {
			log.Printf("[HANDLER:%s] ERROR: Failed to connect to upstream server %s: %v", connID, serverAddr, err)
			log.Printf("[HANDLER:%s] This could be due to: 1) Server unreachable, 2) Firewall blocking, 3) Wrong destination", connID)
			errorMsg := fmt.Sprintf("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nFailed to connect to upstream server: %s", serverAddr)
			clientConn.Write([]byte(errorMsg))
			return fmt.Errorf("failed to connect to server: %w", err)
		}
		defer serverConn.Close()

		log.Printf("[HANDLER:%s] Successfully connected to upstream server %s", connID, serverAddr)

		// Update server connection state
		proxyCtx.Server.State = StateOpen
		now := time.Now()
		proxyCtx.Server.TimestampTCPSetup = &now

		// Forward the peeked data first
		log.Printf("[HANDLER:%s] Forwarding peeked %d bytes to server", connID, len(peekedData))
		if _, err := serverConn.Write(peekedData); err != nil {
			log.Printf("[HANDLER:%s] ERROR: Failed to forward peeked data: %v", connID, err)
			return fmt.Errorf("failed to forward peeked data: %w", err)
		}

		// Set up transparent layer with connections
		if len(proxyCtx.Layers) > 0 {
			if transparentLayer, ok := proxyCtx.Layers[0].(*TransparentProxyLayer); ok {
				transparentLayer.SetConnections(clientConn, serverConn)
			}
		}

		// Start event propagation
		startEvent := StartEvent{}
		if len(proxyCtx.Layers) > 0 {
			log.Printf("[HANDLER:%s] Propagating start event through %d layer(s)", connID, len(proxyCtx.Layers))
			if err := proxyCtx.Layers[0].HandleEvent(ctx, startEvent); err != nil {
				log.Printf("[HANDLER:%s] ERROR: Failed to handle start event: %v", connID, err)
				return fmt.Errorf("failed to handle start event: %w", err)
			}
			log.Printf("[HANDLER:%s] Start event processed successfully", connID)
		}

		// Now do bidirectional forwarding
		return h.forwardBidirectional(ctx, connID, clientConn, serverConn, proxyCtx)
	}

	// Original path: destination was already known
	serverAddr := fmt.Sprintf("%s:%d", proxyCtx.Server.Address.Host, proxyCtx.Server.Address.Port)
	log.Printf("[HANDLER:%s] Connecting to upstream server: %s (from client %s)", connID, serverAddr, proxyCtx.Client.PeerName)

	// Use a dialer with timeout
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	serverConn, err := dialer.Dial("tcp", serverAddr)
	if err != nil {
		log.Printf("[HANDLER:%s] ERROR: Failed to connect to upstream server %s: %v", connID, serverAddr, err)
		log.Printf("[HANDLER:%s] This could be due to: 1) Server unreachable, 2) Firewall blocking, 3) Wrong destination", connID)

		// Try to send an error response to the client if possible
		// For HTTP, this would be a 502 Bad Gateway
		errorMsg := fmt.Sprintf("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nFailed to connect to upstream server: %s", serverAddr)
		clientConn.Write([]byte(errorMsg))

		return fmt.Errorf("failed to connect to server: %w", err)
	}
	defer serverConn.Close()

	log.Printf("[HANDLER:%s] Successfully connected to upstream server %s", connID, serverAddr)

	// Update server connection state
	proxyCtx.Server.State = StateOpen
	now := time.Now()
	proxyCtx.Server.TimestampTCPSetup = &now

	// Set up transparent layer with connections
	if len(proxyCtx.Layers) > 0 {
		if transparentLayer, ok := proxyCtx.Layers[0].(*TransparentProxyLayer); ok {
			transparentLayer.SetConnections(clientConn, serverConn)
		}
	}

	// Start event propagation
	startEvent := StartEvent{}
	if len(proxyCtx.Layers) > 0 {
		log.Printf("[HANDLER:%s] Propagating start event through %d layer(s)", connID, len(proxyCtx.Layers))
		if err := proxyCtx.Layers[0].HandleEvent(ctx, startEvent); err != nil {
			log.Printf("[HANDLER:%s] ERROR: Failed to handle start event: %v", connID, err)
			return fmt.Errorf("failed to handle start event: %w", err)
		}
		log.Printf("[HANDLER:%s] Start event processed successfully", connID)
	}

	// Bidirectional forwarding: client -> server and server -> client
	return h.forwardBidirectional(ctx, connID, clientConn, serverConn, proxyCtx)
}

// forwardBidirectional handles bidirectional data forwarding between client and server
func (h *ConnectionHandler) forwardBidirectional(ctx context.Context, connID string, clientConn, serverConn net.Conn, proxyCtx *Context) error {
	// Track bytes for logging (shared between goroutines)
	var clientBytes, serverBytes int64
	var mu sync.Mutex

	// Bidirectional forwarding: client -> server and server -> client
	errChan := make(chan error, 2)

	// Forward client -> server
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := clientConn.Read(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					log.Printf("[HANDLER:%s] Client connection closed (sent %d bytes to server)", connID, clientBytes)
					errChan <- nil
					return
				}
				log.Printf("[HANDLER:%s] ERROR: Client read error: %v", connID, err)
				errChan <- fmt.Errorf("client read error: %w", err)
				return
			}

			mu.Lock()
			clientBytes += int64(n)
			mu.Unlock()

			// Log request data
			previewLen := 200
			if n < previewLen {
				previewLen = n
			}
			preview := string(buf[:previewLen])
			if len(preview) > 0 {
				preview = fmt.Sprintf("%.200s", preview)
			}

			log.Printf("[HANDLER:%s] Forwarding %d bytes from client to server", connID, n)
			if len(preview) > 0 && len(preview) < 300 {
				log.Printf("[HANDLER:%s] Data preview: %q", connID, preview)
			}

			// Forward to server
			written, err := serverConn.Write(buf[:n])
			if err != nil {
				log.Printf("[HANDLER:%s] ERROR: Failed to write to server: %v", connID, err)
				errChan <- fmt.Errorf("server write error: %w", err)
				return
			}
			if written != n {
				log.Printf("[HANDLER:%s] WARNING: Partial write to server: %d/%d bytes", connID, written, n)
			}
			log.Printf("[HANDLER:%s] Successfully forwarded %d bytes to server", connID, written)

			// Create data received event for layers
			dataEvent := DataReceivedEvent{
				Connection: &proxyCtx.Client.Connection,
				Data:       buf[:n],
			}

			// Propagate through layers (for logging/analysis)
			for _, layer := range proxyCtx.Layers {
				if err := layer.HandleEvent(ctx, dataEvent); err != nil {
					log.Printf("[HANDLER:%s] ERROR: Layer error: %v", connID, err)
				}
			}
		}
	}()

	// Forward server -> client
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := serverConn.Read(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					log.Printf("[HANDLER:%s] Server connection closed (sent %d bytes to client)", connID, serverBytes)
					errChan <- nil
					return
				}
				log.Printf("[HANDLER:%s] ERROR: Server read error: %v", connID, err)
				errChan <- fmt.Errorf("server read error: %w", err)
				return
			}

			mu.Lock()
			serverBytes += int64(n)
			mu.Unlock()
			log.Printf("[HANDLER:%s] Received %d bytes from server, forwarding to client", connID, n)

			// Forward to client
			written, err := clientConn.Write(buf[:n])
			if err != nil {
				log.Printf("[HANDLER:%s] ERROR: Failed to write to client: %v", connID, err)
				errChan <- fmt.Errorf("client write error: %w", err)
				return
			}
			if written != n {
				log.Printf("[HANDLER:%s] WARNING: Partial write to client: %d/%d bytes", connID, written, n)
			}
			log.Printf("[HANDLER:%s] Successfully forwarded %d bytes to client", connID, written)
		}
	}()

	// Wait for either direction to close or error
	err := <-errChan
	if err != nil {
		log.Printf("[HANDLER:%s] Connection error: %v (client: %d bytes, server: %d bytes)",
			connID, err, clientBytes, serverBytes)
		return err
	}

	log.Printf("[HANDLER:%s] Connection completed (client->server: %d bytes, server->client: %d bytes)",
		connID, clientBytes, serverBytes)
	return nil
}

// extractDestinationFromData extracts the destination host from TLS SNI or HTTP Host header
func extractDestinationFromData(data []byte, portHint *Address) *Address {
	if len(data) < 5 {
		return nil
	}

	// Check if this is a TLS handshake (starts with 0x16 for handshake, 0x03 for TLS version)
	if len(data) >= 5 && data[0] == 0x16 && data[1] == 0x03 {
		// This is a TLS ClientHello, try to extract SNI
		host := extractSNIFromTLS(data)
		if host != "" {
			port := 443
			if portHint != nil {
				port = portHint.Port
			}
			log.Printf("[EXTRACT] Extracted SNI from TLS handshake: %s", host)
			return &Address{
				Host: host,
				Port: port,
			}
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
			if portHint != nil {
				port = portHint.Port
			}
			log.Printf("[EXTRACT] Extracted Host from HTTP header: %s", host)
			return &Address{
				Host: host,
				Port: port,
			}
		}
	}

	log.Printf("[EXTRACT] WARNING: Could not extract destination from data (first 50 bytes: %q)",
		string(data[:min(50, len(data))]))
	return nil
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
		extLen := int(data[offset])<<8 | int(data[offset+1])
		offset += 2

		// Extension type 0x0000 is server_name (SNI)
		if extType == 0x0000 && extLen > 5 && offset+extLen <= len(data) {
			// SNI extension structure:
			// [0-1] = server name list length (2 bytes)
			// [2] = name type (0x00 = host_name)
			// [3-4] = name length (2 bytes)
			// [5+] = name
			if data[offset+2] == 0x00 { // host_name
				nameLen := int(data[offset+3])<<8 | int(data[offset+4])
				if offset+5+nameLen <= len(data) {
					name := string(data[offset+5 : offset+5+nameLen])
					return name
				}
			}
		}

		offset += extLen
	}

	return ""
}

// extractHostFromHTTP extracts Host header from HTTP request
func extractHostFromHTTP(data string) string {
	// Look for "Host: " in the headers
	hostPrefix := "\r\nHost: "
	hostIdx := -1

	// Try case-insensitive search
	dataLower := data
	for i := 0; i < len(dataLower)-len(hostPrefix)+1; i++ {
		if i+len(hostPrefix) <= len(dataLower) {
			substr := dataLower[i : i+len(hostPrefix)]
			if substr == "\r\nHost: " || substr == "\r\nhost: " || substr == "\r\nHOST: " {
				hostIdx = i + len(hostPrefix)
				break
			}
		}
	}

	if hostIdx == -1 {
		// Try without \r
		hostPrefix2 := "\nHost: "
		for i := 0; i < len(dataLower)-len(hostPrefix2)+1; i++ {
			if i+len(hostPrefix2) <= len(dataLower) {
				substr := dataLower[i : i+len(hostPrefix2)]
				if substr == "\nHost: " || substr == "\nhost: " || substr == "\nHOST: " {
					hostIdx = i + len(hostPrefix2)
					break
				}
			}
		}
	}

	if hostIdx == -1 {
		return ""
	}

	// Extract host value (until \r, \n, or space)
	hostEnd := hostIdx
	for hostEnd < len(data) && data[hostEnd] != '\r' && data[hostEnd] != '\n' && data[hostEnd] != ' ' {
		hostEnd++
	}

	if hostEnd > hostIdx {
		host := data[hostIdx:hostEnd]
		// Remove port if present
		if colonIdx := -1; colonIdx == -1 {
			for i := 0; i < len(host); i++ {
				if host[i] == ':' {
					colonIdx = i
					break
				}
			}
			if colonIdx > 0 {
				host = host[:colonIdx]
			}
		}
		return host
	}

	return ""
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Helper functions

func generateID() string {
	// Generate a UUID-like ID (simplified)
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func parseAddr(addr string) (*Address, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	var port int
	fmt.Sscanf(portStr, "%d", &port)

	return &Address{
		Host: host,
		Port: port,
	}, nil
}

// Example usage
func main() {
	options := &Options{
		ConnectionStrategy: "eager",
		KeepHostHeader:     false,
	}

	server, err := NewTransparentProxyServer(":8080", options)
	if err != nil {
		log.Fatalf("Failed to create transparent proxy server: %v", err)
	}

	ctx := context.Background()
	if err := server.Serve(ctx); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
