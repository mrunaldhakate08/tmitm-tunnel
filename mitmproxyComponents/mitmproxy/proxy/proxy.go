// Package proxy implements the MitM Proxy (Forward Proxy).
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/cert"
	"net"
	"net/http"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

type Options struct {
	Debug                       int
	Addr                        string
	TransparentAddr             string // Address for transparent proxy mode (empty = disabled)
	StreamLargeBodies           int64  // When the request or response body is larger then this in bytes, turn into stream model.
	InsecureSkipVerifyTLS       bool
	CA                          cert.Getter
	ProxyAuthenticationUsername string
	ProxyAuthenticationPassword string
}

type Proxy struct {
	Opts    *Options
	Version string
	Addons  []Addon

	server              *http.Server
	interceptor         *middle
	transparentListener net.Listener
	transparentUDPConn  *net.UDPConn
	transparentHandler  *TransparentProxyHandler
	tunnelServer        interface{} // Will store *tunnelServer.TunnelServer reference for IP authentication
}

func authMiddleware(username, password string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if username == "" && password == "" {
			// No authentication required
			next.ServeHTTP(w, r)
			return
		}

		auth := r.Header.Get("Proxy-Authorization")
		if auth == "" {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Restricted"`)
			http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
			return
		}

		auth = strings.TrimPrefix(auth, "Basic ")
		authBytes, err := base64.StdEncoding.DecodeString(auth)
		if err != nil {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Restricted"`)
			http.Error(w, "Invalid proxy authentication", http.StatusProxyAuthRequired)
			return
		}

		authParts := strings.SplitN(string(authBytes), ":", 2)
		if len(authParts) != 2 || authParts[0] != username || authParts[1] != password {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Restricted"`)
			http.Error(w, "Invalid proxy authentication", http.StatusProxyAuthRequired)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func NewProxy(opts *Options) (*Proxy, error) {
	if opts.StreamLargeBodies <= 0 {
		opts.StreamLargeBodies = 1024 * 1024 * 100000 // default_application: 5mb
	}

	proxy := &Proxy{
		Opts:    opts,
		Version: "1.3.1",
		Addons:  make([]Addon, 0),
	}

	proxy.server = &http.Server{
		Addr:    opts.Addr,
		Handler: proxy,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			wc := c.(*wrapClientConn)
			connCtx := newConnContext(wc, proxy)
			for _, addon := range proxy.Addons {
				addon.ClientConnected(connCtx.ClientConn)
			}
			wc.connCtx = connCtx
			return context.WithValue(ctx, connContextKey, connCtx)
		},
	}

	// Add authentication middleware
	proxy.server.Handler = authMiddleware(opts.ProxyAuthenticationUsername, opts.ProxyAuthenticationPassword, proxy.server.Handler)

	interceptor, err := newMiddle(proxy)
	if err != nil {
		return nil, err
	}
	proxy.interceptor = interceptor

	// Initialize transparent proxy handler
	// In tunnel mode, TransparentAddr is empty but we still need the handler
	// for HandleTunnelConnection() to process tunnel flows
	// In regular transparent mode, TransparentAddr is set and handler is used for listening
	proxy.transparentHandler = NewTransparentProxyHandler(proxy)

	return proxy, nil
}

func (proxy *Proxy) AddAddon(addon Addon) {
	proxy.Addons = append(proxy.Addons, addon)
}

// SetTunnelServer sets the tunnel server reference for IP authentication
func (proxy *Proxy) SetTunnelServer(tunnelServer interface{}) {
	proxy.tunnelServer = tunnelServer
	// Also set it on transparent handler if it exists
	if proxy.transparentHandler != nil {
		proxy.transparentHandler.tunnelServer = tunnelServer
	}
}

// HandleTunnelConnection handles a connection from tunnel server through transparent proxy
// The device_id is extracted from TunnelConn (set via custom packet wrapping)
func (proxy *Proxy) HandleTunnelConnection(ctx context.Context, conn net.Conn, originalDst *net.TCPAddr) error {
	if proxy.transparentHandler == nil {
		return fmt.Errorf("transparent proxy handler not initialized")
	}

	// Extract device_id from TunnelConn if it implements GetDeviceID
	// This device_id comes from packet metadata (custom wrapping)
	log.Infof("[FLOW-4-PROXY] === HANDLETUNNELCONNECTION CALLED ===")
	log.Infof("[FLOW-4-PROXY] Original destination: %s", originalDst.String())
	if deviceIDGetter, ok := conn.(interface{ GetDeviceID() string }); ok {
		deviceID := deviceIDGetter.GetDeviceID()
		if deviceID != "" {
			// Add device_id to context for use in transparent proxy handler
			ctx = context.WithValue(ctx, DeviceIDContextKey{}, deviceID)
			log.Infof("[FLOW-4-PROXY] Extracted device_id from TunnelConn: '%s'", deviceID)
			log.Infof("[FLOW-4-PROXY] Setting device_id in context for transparent handler")
		} else {
			log.Warnf("[FLOW-4-PROXY] WARNING: TunnelConn.GetDeviceID() returned empty string")
		}
	} else {
		log.Warnf("[FLOW-4-PROXY] WARNING: Connection does not implement GetDeviceID()")
	}

	// Create a custom OriginalDestination that returns the provided destination
	customDst := &customOriginalDestination{originalDst: originalDst}

	// Temporarily replace the handler's originalDst
	originalHandler := proxy.transparentHandler.originalDst
	proxy.transparentHandler.originalDst = customDst
	defer func() {
		proxy.transparentHandler.originalDst = originalHandler
	}()

	// Handle the connection
	return proxy.transparentHandler.HandleConnection(ctx, conn)
}

// customOriginalDestination implements OriginalDestination interface
type customOriginalDestination struct {
	originalDst *net.TCPAddr
}

func (c *customOriginalDestination) GetOriginalDestination(conn net.Conn) (*net.TCPAddr, error) {
	return c.originalDst, nil
}

func (c *customOriginalDestination) GetOriginalDestinationUDP(conn *net.UDPConn, clientAddr *net.UDPAddr) (*net.UDPAddr, error) {
	return nil, fmt.Errorf("UDP not supported")
}

func (proxy *Proxy) Start() error {
	addr := proxy.server.Addr
	if addr == "" {
		addr = ":http"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	go proxy.interceptor.start()

	// Start transparent proxy if enabled
	if proxy.Opts.TransparentAddr != "" {
		go func() {
			if err := proxy.StartTransparent(); err != nil {
				log.Errorf("Transparent proxy error: %v", err)
			}
		}()
	}

	log.Infof("Proxy start listen at %v\n", proxy.server.Addr)
	pln := &wrapListener{
		Listener: ln,
		proxy:    proxy,
	}
	return proxy.server.Serve(pln)
}

func (proxy *Proxy) Close() error {
	err := proxy.server.Close()
	proxy.interceptor.close()
	if proxy.transparentListener != nil {
		proxy.transparentListener.Close()
	}
	if proxy.transparentUDPConn != nil {
		proxy.transparentUDPConn.Close()
	}
	// Stop packet capture if transparent handler exists
	if proxy.transparentHandler != nil && proxy.transparentHandler.packetCapture != nil {
		proxy.transparentHandler.packetCapture.Stop()
	}
	return err
}

func (proxy *Proxy) Shutdown(ctx context.Context) error {
	err := proxy.server.Shutdown(ctx)
	proxy.interceptor.close()
	if proxy.transparentListener != nil {
		proxy.transparentListener.Close()
	}
	if proxy.transparentUDPConn != nil {
		proxy.transparentUDPConn.Close()
	}
	// Stop packet capture if transparent handler exists
	if proxy.transparentHandler != nil && proxy.transparentHandler.packetCapture != nil {
		proxy.transparentHandler.packetCapture.Stop()
	}
	return err
}

// StartTransparent starts the transparent proxy server
func (proxy *Proxy) StartTransparent() error {
	if proxy.transparentHandler == nil {
		return fmt.Errorf("transparent proxy handler not initialized")
	}

	addr := proxy.Opts.TransparentAddr
	if addr == "" {
		return fmt.Errorf("transparent proxy address not configured")
	}

	// Note: Interceptor is already started in Start() method, no need to start again

	// Start TCP listener for HTTP/1, HTTP/2, and HTTPS
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on transparent proxy address %s: %w", addr, err)
	}

	proxy.transparentListener = ln
	log.Infof("Transparent proxy TCP listening on %s", addr)

	// Start UDP listener for HTTP/3 (QUIC)
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("failed to resolve UDP address %s: %w", addr, err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on transparent proxy UDP address %s: %w", addr, err)
	}

	proxy.transparentUDPConn = udpConn
	log.Infof("Transparent proxy UDP listening on %s", addr)

	ctx := context.Background()

	// Handle TCP connections
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-ctx.Done():
					return
				default:
					log.Errorf("Failed to accept transparent TCP connection: %v", err)
					continue
				}
			}

			// Handle each connection in a goroutine
			go func(c net.Conn) {
				defer func() {
					// Recover from panics
					if r := recover(); r != nil {
						log.Errorf("Panic in connection handler: %v", r)
					}
				}()

				// Set connection timeout
				if tcpConn, ok := c.(*net.TCPConn); ok {
					tcpConn.SetKeepAlive(true)
					tcpConn.SetKeepAlivePeriod(30 * time.Second)
				}

				if err := proxy.transparentHandler.HandleConnection(ctx, c); err != nil {
					log.Debugf("Transparent TCP connection error: %v", err)
				}
			}(conn)
		}
	}()

	// Handle UDP packets
	go func() {
		if err := proxy.transparentHandler.HandleUDPPackets(ctx, udpConn); err != nil {
			log.Errorf("Transparent UDP handler error: %v", err)
		}
	}()

	// Block on TCP listener (UDP is handled in goroutine)
	select {}
}

func (proxy *Proxy) ServeHTTP(res http.ResponseWriter, req *http.Request) {
	if req.Method == "CONNECT" {
		proxy.handleConnect(res, req)
		return
	}

	log := log.WithFields(log.Fields{
		"in":     "Proxy.ServeHTTP",
		"url":    req.URL,
		"method": req.Method,
	})

	if !req.URL.IsAbs() || req.URL.Host == "" {
		res.WriteHeader(400)
		_, err := io.WriteString(res, "This is a proxy server and cannot initiate requests directly.")
		if err != nil {
			log.Error(err)
		}
		return
	}

	reply := func(response *Response, body io.Reader) {
		if response.Header != nil {
			for key, value := range response.Header {
				for _, v := range value {
					res.Header().Add(key, v)
				}
			}
		}
		if response.close {
			res.Header().Add("Connection", "close")
		}
		res.WriteHeader(response.StatusCode)

		if body != nil {
			_, err := io.Copy(res, body)
			if err != nil {
				logErr(log, err)
			}
		}
		if response.BodyReader != nil {
			_, err := io.Copy(res, response.BodyReader)
			if err != nil {
				logErr(log, err)
			}
		}
		if response.Body != nil && len(response.Body) > 0 {
			_, err := res.Write(response.Body)
			if err != nil {
				logErr(log, err)
			}
		}
	}

	// when addons panic
	defer func() {
		if err := recover(); err != nil {
			log.Warnf("Recovered: %v\n", err)
		}
	}()

	f := newFlow()
	f.Request = newRequest(req)
	connCtxValue := req.Context().Value(connContextKey)
	if connCtxValue != nil {
		f.ConnContext = connCtxValue.(*ConnContext)
		if f.ConnContext != nil {
			log.Debugf("[PROXY] ConnContext found, DeviceID: '%s' for request: %s %s", f.ConnContext.DeviceID, req.Method, req.URL.String())
		} else {
			log.Warnf("[PROXY] ConnContext is nil after type assertion for request: %s %s", req.Method, req.URL.String())
		}
	} else {
		log.Warnf("[PROXY] ConnContext is nil in request context for request: %s %s", req.Method, req.URL.String())
	}
	defer f.finish()

	// trigger addon event Requestheaders
	for _, addon := range proxy.Addons {
		addon.Requestheaders(f)
		if f.Response != nil {
			reply(f.Response, nil)
			return
		}
	}

	// Read request body
	var reqBody io.Reader = req.Body
	if !f.Stream {
		reqBuf, r, err := readerToBuffer(req.Body, proxy.Opts.StreamLargeBodies)
		reqBody = r
		if err != nil {
			log.Error(err)
			res.WriteHeader(502)
			return
		}

		if reqBuf == nil {
			log.Warnf("request body size >= %v\n", proxy.Opts.StreamLargeBodies)
			f.Stream = true
		} else {
			f.Request.Body = reqBuf

			// trigger addon event Request
			for _, addon := range proxy.Addons {
				addon.Request(f)
				if f.Response != nil {
					reply(f.Response, nil)
					return
				}
			}
			reqBody = bytes.NewReader(f.Request.Body)
		}
	}

	for _, addon := range proxy.Addons {
		reqBody = addon.StreamRequestModifier(f, reqBody)
	}
	proxyReq, err := http.NewRequest(f.Request.Method, f.Request.URL.String(), reqBody)
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}

	for key, value := range f.Request.Header {
		for _, v := range value {
			proxyReq.Header.Add(key, v)
		}
	}

	f.ConnContext.initHttpServerConn()

	// Log timing for WebSocket upgrade
	startTime := time.Now()
	log.Debugf("[TIMING] Starting request to server")

	proxyRes, err := f.ConnContext.ServerConn.client.Do(proxyReq)
	if err != nil {
		logErr(log, err)
		res.WriteHeader(502)
		return
	}

	log.Debugf("[TIMING] Got response from server in %v", time.Since(startTime))

	if req.Header.Get("Accept") == "text/event-stream" {
		for key, values := range proxyRes.Header {
			for _, value := range values {
				res.Header().Add(key, value)
			}
		}

		// Get the flusher
		flusher, ok := res.(http.Flusher)
		if !ok {
			http.Error(res, "Streaming unsupported", http.StatusInternalServerError)
			return
		}

		// Immediately flush headers
		res.WriteHeader(200)
		flusher.Flush()

		// Close the connection when done
		defer proxyRes.Body.Close()

		// Create a scanner to read the response body line by line
		scanner := bufio.NewScanner(proxyRes.Body)
		for scanner.Scan() {
			// Forward each line as SSE data
			fmt.Fprintf(res, "%s\n", scanner.Text())
			flusher.Flush()
		}

		// Store the response for logging
		f.Response = &Response{
			StatusCode: proxyRes.StatusCode,
			Header:     proxyRes.Header,
		}
		return
	}

	if proxyRes.Close {
		f.ConnContext.closeAfterResponse = true
	}

	f.Response = &Response{
		StatusCode: proxyRes.StatusCode,
		Header:     proxyRes.Header,
		close:      proxyRes.Close,
	}

	// Check if this is a WebSocket upgrade response (101 Switching Protocols)
	// Must check BEFORE reading response body to avoid timeout/delay
	if f.Response.StatusCode == 101 &&
		strings.EqualFold(req.Header.Get("Connection"), "Upgrade") &&
		strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		// WebSocket upgrade - need to hijack immediately
		wsStartTime := time.Now()
		log.Infof("[WSS] WebSocket upgrade detected (101), hijacking IMMEDIATELY")
		log.Debugf("[TIMING] WebSocket detection at %v from request start", time.Since(startTime))

		// For WebSocket, DON'T close proxyRes.Body - the connection will stay open for transfer
		// We'll handle cleanup after transfer ends

		// Hijack FIRST before sending any response
		hijackTime := time.Now()
		cconn, bufWriter, err := res.(http.Hijacker).Hijack()
		if err != nil {
			log.Errorf("[WSS] Failed to hijack for WebSocket: %v", err)
			res.WriteHeader(502)
			return
		}

		log.Infof("[WSS] Successfully hijacked connection in %v", time.Since(hijackTime))
		log.Debugf("[TIMING] Total time from request to hijack: %v", time.Since(startTime))

		// Manually write the 101 response using the buffered writer
		writeTime := time.Now()
		statusLine := fmt.Sprintf("HTTP/1.1 %d %s\r\n", f.Response.StatusCode, http.StatusText(f.Response.StatusCode))
		_, err = bufWriter.WriteString(statusLine)
		if err != nil {
			log.Errorf("[WSS] Failed to write status line: %v", err)
			cconn.Close()
			return
		}

		// Write headers
		for key, values := range f.Response.Header {
			for _, value := range values {
				_, err = bufWriter.WriteString(fmt.Sprintf("%s: %s\r\n", key, value))
				if err != nil {
					log.Errorf("[WSS] Failed to write header: %v", err)
					cconn.Close()
					return
				}
			}
		}

		// Write the final CRLF to end headers
		_, err = bufWriter.WriteString("\r\n")
		if err != nil {
			log.Errorf("[WSS] Failed to write header terminator: %v", err)
			cconn.Close()
			return
		}

		// Flush the buffered writer to send the response
		err = bufWriter.Flush()
		if err != nil {
			log.Errorf("[WSS] Failed to flush 101 response: %v", err)
			cconn.Close()
			return
		}

		log.Infof("[WSS] Successfully sent 101 response to client in %v", time.Since(writeTime))
		log.Debugf("[TIMING] Total time from upgrade detection to response sent: %v", time.Since(wsStartTime))

		// Get the server connection
		var serverConn net.Conn
		connCtx := f.ConnContext
		if connCtx.ServerConn.tlsConn != nil {
			serverConn = connCtx.ServerConn.tlsConn
			log.Infof("[WSS] Using TLS server connection")
		} else if connCtx.ServerConn.Conn != nil {
			serverConn = connCtx.ServerConn.Conn
			log.Infof("[WSS] Using plain server connection")
		}

		if serverConn == nil {
			log.Errorf("[WSS] No server connection available for WebSocket transfer")
			cconn.Close()
			return
		}

		// Clear all deadlines for long-lived connection
		cconn.SetDeadline(time.Time{})
		serverConn.SetDeadline(time.Time{})

		// Transfer bidirectionally: cconn <-> serverConn
		log.Infof("[WSS] Starting WebSocket bidirectional transfer")
		log.Infof("[TIMING] Total WebSocket setup time: %v", time.Since(startTime))
		transfer(log, serverConn, cconn)
		log.Infof("[WSS] WebSocket transfer ended")

		// Now cleanup - close the response body after transfer ends
		proxyRes.Body.Close()
		return
	}

	// For non-WebSocket responses, close body with defer
	defer proxyRes.Body.Close()

	// trigger addon event Responseheaders
	for _, addon := range proxy.Addons {
		addon.Responseheaders(f)
		if f.Response.Body != nil {
			reply(f.Response, nil)
			return
		}
	}

	// Read response body
	var resBody io.Reader = proxyRes.Body
	if !f.Stream {
		resBuf, r, err := readerToBuffer(proxyRes.Body, proxy.Opts.StreamLargeBodies)
		resBody = r
		if err != nil {
			log.Error(err)
			res.WriteHeader(502)
			return
		}
		if resBuf == nil {
			log.Warnf("response body size >= %v\n", proxy.Opts.StreamLargeBodies)
			f.Stream = true
		} else {
			f.Response.Body = resBuf

			// trigger addon event Response
			for _, addon := range proxy.Addons {
				addon.Response(f)
			}
		}
	}
	for _, addon := range proxy.Addons {
		resBody = addon.StreamResponseModifier(f, resBody)
	}

	reply(f.Response, resBody)
}

func (proxy *Proxy) handleConnect(res http.ResponseWriter, req *http.Request) {
	log := log.WithFields(log.Fields{
		"in":   "Proxy.handleConnect",
		"host": req.Host,
	})

	conn, err := proxy.interceptor.dial(req)
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}
	defer conn.Close()

	cconn, _, err := res.(http.Hijacker).Hijack()
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}

	// cconn.(*net.TCPConn).SetLinger(0) // send RST other than FIN when finished, to avoid TIME_WAIT state
	// cconn.(*net.TCPConn).SetKeepAlive(false)
	defer cconn.Close()

	_, err = io.WriteString(cconn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if err != nil {
		log.Error(err)
		return
	}

	transfer(log, conn, cconn)
}
