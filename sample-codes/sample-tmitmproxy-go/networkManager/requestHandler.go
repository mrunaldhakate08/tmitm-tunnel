package networkManager

import (
	"fmt"
	"net"
	"strings"

	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"

	log "github.com/sirupsen/logrus"
)

func (a *RequestModifier) Request(flow *proxy.Flow) {
	// Get device_id from ConnContext
	deviceID := flow.ConnContext.DeviceID

	// If no device_id, this is not an authenticated device connection
	// You can choose to allow or block - for now, we'll allow
	if deviceID == "" {
		log.Debugf("[REQUEST] No device_id for request: %s %s", flow.Request.Method, flow.Request.URL.String())
		return
	}
	log.Infof("[REQUEST] Device_id for request: %s, %s", deviceID, flow.Request.URL.String())
	// Extract hostname from request URL
	hostname := flow.Request.URL.Host
	// Remove port if present
	if host, _, err := net.SplitHostPort(hostname); err == nil {
		hostname = host
	}

	// Check if this domain should be blocked for this device
	if shouldBlockDomain(deviceID, hostname) {
		log.Warnf("[BLOCK] Blocking domain %s for device_id: %s", hostname, deviceID)

		// Create block response
		blockResponse := &proxy.Response{
			StatusCode: 403,
			Header:     make(map[string][]string),
			Body:       []byte(fmt.Sprintf(blockPageHTML, deviceID, hostname)),
		}
		blockResponse.Header["Content-Type"] = []string{"text/html; charset=utf-8"}
		blockResponse.Header["Connection"] = []string{"close"}

		// Set response to block the request
		flow.Response = blockResponse
		return
	}

	log.Debugf("[REQUEST] Allowing request from device_id: %s to %s", deviceID, hostname)
}

// shouldBlockDomain checks if a domain should be blocked for a specific device_id
func shouldBlockDomain(deviceID, hostname string) bool {
	// Define blocking rules per device
	// Format: device_id -> list of blocked domains
	blockedDomains := map[string][]string{
		"asdfg-1234-12345-123asd": {"xecurify.com", "blocked-site.com"},
		"device-d2":               {}, // No blocking for device-d2
		// Add more device rules here
	}

	domains, exists := blockedDomains[deviceID]
	if !exists {
		return false // No blocking rules for this device
	}

	// Check if hostname matches any blocked domain
	for _, blocked := range domains {
		// Exact match
		if hostname == blocked {
			return true
		}
		// Subdomain match (e.g., "subdomain.xecurify.com" matches "xecurify.com")
		if strings.HasSuffix(hostname, "."+blocked) {
			return true
		}
	}

	return false
}

// blockPageHTML is the HTML template for blocked pages
const blockPageHTML = `
<!DOCTYPE html>
<html>
<head>
	<title>Access Blocked</title>
	<style>
		body {
			font-family: Arial, sans-serif;
			text-align: center;
			padding: 50px;
			background-color: #f5f5f5;
		}
		.container {
			background-color: white;
			padding: 30px;
			border-radius: 10px;
			box-shadow: 0 2px 10px rgba(0,0,0,0.1);
			max-width: 600px;
			margin: 0 auto;
		}
		h1 {
			color: #d32f2f;
		}
		p {
			color: #666;
			line-height: 1.6;
		}
	</style>
</head>
<body>
	<div class="container">
		<h1>Access Blocked</h1>
		<p>The domain <strong>%s</strong> has been blocked for your device.</p>
		<p>Device ID: <code>%s</code></p>
		<p>If you believe this is an error, please contact your administrator.</p>
	</div>
</body>
</html>
`
