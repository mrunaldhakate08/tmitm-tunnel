package proxy

import (
	"bufio"
	"crypto/tls"
	"io"
	"mitmproxy-go/networkManager/middleware"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Currently only forwarding websocket flow.

type webSocket struct{}

var defaultWebSocket webSocket

// bufferedConnWrapper wraps a net.Conn with a bufio.Reader to preserve buffered data
type bufferedConnWrapper struct {
	*bufio.Reader
	net.Conn
}

func (b *bufferedConnWrapper) Read(p []byte) (int, error) {
	return b.Reader.Read(p)
}

// Write, Close, and other methods are delegated to the underlying Conn
func (b *bufferedConnWrapper) Write(p []byte) (int, error) {
	return b.Conn.Write(p)
}

func (b *bufferedConnWrapper) Close() error {
	return b.Conn.Close()
}

func (b *bufferedConnWrapper) LocalAddr() net.Addr {
	return b.Conn.LocalAddr()
}

func (b *bufferedConnWrapper) RemoteAddr() net.Addr {
	return b.Conn.RemoteAddr()
}

func (b *bufferedConnWrapper) SetDeadline(t time.Time) error {
	return b.Conn.SetDeadline(t)
}

func (b *bufferedConnWrapper) SetReadDeadline(t time.Time) error {
	return b.Conn.SetReadDeadline(t)
}

func (b *bufferedConnWrapper) SetWriteDeadline(t time.Time) error {
	return b.Conn.SetWriteDeadline(t)
}

func (s *webSocket) ws(conn net.Conn, host string) {
	log := log.WithField("in", "webSocket.ws").WithField("host", host)

	defer conn.Close()
	remoteConn, err := net.Dial("tcp", host)
	if err != nil {
		logErr(log, err)
		return
	}
	defer remoteConn.Close()
	transfer(log, conn, remoteConn)
}

func (s *webSocket) wss(res http.ResponseWriter, req *http.Request) {
	log := log.WithField("in", "webSocket.wss").WithField("host", req.Host)

	terminateWssRequest := middleware.WebSocketRequestMiddlewareHandler(req)
	if terminateWssRequest {
		res.WriteHeader(403)
		return
	}

	// Hijack the connection
	cconn, _, err := res.(http.Hijacker).Hijack()
	if err != nil {
		log.Errorf("Hijack: %v\n", err)
		res.WriteHeader(502)
		return
	}

	// Configure the hijacked connection to keep it alive
	if tcpConn, ok := cconn.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
	}

	// Create new TLS connection and send upgrade request
	upgradeBuf, err := httputil.DumpRequest(req, false)
	if err != nil {
		log.Errorf("DumpRequest: %v\n", err)
		return
	}
	
	host := req.Host
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}
	
	// Use hostname from URL if available, otherwise use Host header
	if req.URL != nil && req.URL.Host != "" {
		host = req.URL.Host
		if !strings.Contains(host, ":") {
			host = host + ":443"
		}
	}
	
	serverConn, err := tls.Dial("tcp", host, nil)
	if err != nil {
		log.Errorf("tls.Dial: %v\n", err)
		return
	}
	// Don't defer close - transfer() will handle it
	// defer serverConn.Close()

	_, err = serverConn.Write(upgradeBuf)
	if err != nil {
		log.Errorf("wss upgrade: %v\n", err)
		return
	}

	// Read and forward the upgrade response in regular mode too
	br := bufio.NewReader(serverConn)
	serverConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	httpRes, err := http.ReadResponse(br, req)
	serverConn.SetReadDeadline(time.Time{})
	
	if err != nil {
		log.Errorf("[WSS] Failed to read upgrade response: %v", err)
		return
	}
	defer httpRes.Body.Close()
	
	responseBuf, err := httputil.DumpResponse(httpRes, false)
	if err != nil {
		log.Errorf("[WSS] Failed to dump response: %v", err)
		return
	}
	
	if httpRes.ContentLength > 0 {
		body := make([]byte, httpRes.ContentLength)
		io.ReadFull(httpRes.Body, body)
		responseBuf = append(responseBuf, body...)
	} else if httpRes.TransferEncoding != nil {
		body, _ := io.ReadAll(httpRes.Body)
		if len(body) > 0 {
			responseBuf = append(responseBuf, body...)
		}
	}
	
	_, err = cconn.Write(responseBuf)
	if err != nil {
		log.Errorf("[WSS] Failed to write upgrade response: %v", err)
		return
	}
	
	bufferedConn := &bufferedConnWrapper{
		Reader: br,
		Conn:   serverConn,
	}
	
	transfer(log, bufferedConn, cconn)
}
