package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

var normalErrMsgs []string = []string{
	"read: connection reset by peer",
	"write: broken pipe",
	"i/o timeout",
	"net/http: TLS handshake timeout",
	"io: read/write on closed pipe",
	"connect: connection refused",
	"connect: connection reset by peer",
	"use of closed network connection",
}

// Only print unexpected error messages.
func logErr(log *log.Entry, err error) (loged bool) {
	msg := err.Error()

	for _, str := range normalErrMsgs {
		if strings.Contains(msg, str) {
			log.Debug(err)
			return
		}
	}

	log.Error(err)
	loged = true
	return
}

// Forward traffic with timeout protection to prevent resource exhaustion
func transfer(log *log.Entry, server, client io.ReadWriteCloser) {
	// Create context with timeout to prevent hanging connections
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	done := make(chan struct{})
	defer close(done)

	errChan := make(chan error, 2)

	// Set deadlines on connections if they support it
	if conn, ok := server.(net.Conn); ok {
		conn.SetDeadline(time.Now().Add(15 * time.Minute))
	}
	if conn, ok := client.(net.Conn); ok {
		conn.SetDeadline(time.Now().Add(15 * time.Minute))
	}

	// Client to server copy
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Warnf("Panic in client->server transfer: %v", r)
			}
		}()
		_, err := io.Copy(server, client)
		log.Debugln("client copy end", err)
		client.Close()
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case errChan <- err:
			return
		}
	}()

	// Server to client copy
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Warnf("Panic in server->client transfer: %v", r)
			}
		}()
		_, err := io.Copy(client, server)
		log.Debugln("server copy end", err)
		server.Close()

		if clientConn, ok := client.(*wrapClientConn); ok {
			if tcpConn, ok := clientConn.Conn.(*net.TCPConn); ok {
				err := tcpConn.CloseRead()
				log.Debugln("clientConn.Conn.(*net.TCPConn).CloseRead()", err)
			}
		}

		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case errChan <- err:
			return
		}
	}()

	// Wait for both copies to complete or timeout
	completed := 0
	for completed < 2 {
		select {
		case <-ctx.Done():
			// Timeout reached - force close connections
			log.Warnf("Transfer timeout reached, closing connections")
			server.Close()
			client.Close()
			return
		case err := <-errChan:
			completed++
			if err != nil {
				logErr(log, err)
			}
			// If one side completes, we can return (other goroutine will clean up)
			if completed == 1 {
				// Give a short time for the other side to finish
				select {
				case <-time.After(100 * time.Millisecond):
					return
				case err := <-errChan:
					completed++
					if err != nil {
						logErr(log, err)
					}
					return
				}
			}
		}
	}
}

// Try to read Reader into the buffer.
// If the buffer limit size is reached then read from buffered data and rest of connection.
// Otherwise just return buffer.
func readerToBuffer(r io.Reader, limit int64) ([]byte, io.Reader, error) {
	buf := bytes.NewBuffer(make([]byte, 0))
	lr := io.LimitReader(r, limit)

	_, err := io.Copy(buf, lr)
	if err != nil {
		return nil, nil, err
	}

	// If limit is reached.
	if int64(buf.Len()) == limit {
		// Return new Reader.
		return nil, io.MultiReader(bytes.NewBuffer(buf.Bytes()), r), nil
	}

	// Return buffer.
	return buf.Bytes(), nil, nil
}

// Wireshark parse https setup.
var tlsKeyLogWriter io.Writer
var tlsKeyLogOnce sync.Once

func getTLSKeyLogWriter() io.Writer {
	tlsKeyLogOnce.Do(func() {
		logfile := os.Getenv("SSLKEYLOGFILE")
		if logfile == "" {
			return
		}

		writer, err := os.OpenFile(logfile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0666)
		if err != nil {
			log.Debugf("getTlsKeyLogWriter OpenFile error: %v", err)
			return
		}

		tlsKeyLogWriter = writer
	})
	return tlsKeyLogWriter
}
