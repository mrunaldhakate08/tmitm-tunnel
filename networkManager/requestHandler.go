package networkManager

import (
	"fmt"
	"net"

	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"

	log "github.com/sirupsen/logrus"
)

func (a *RequestModifier) Request(flow *proxy.Flow) {
	// Get device_id from ConnContext (extracted from TCP options or tunnel server)
	log.Infof("[FLOW-7-REQUEST] === REQUEST HANDLER CALLED ===")
	log.Infof("[FLOW-7-REQUEST] Request: %s %s", flow.Request.Method, flow.Request.URL.String())
	deviceID := ""
	if flow.ConnContext != nil {
		deviceID = flow.ConnContext.DeviceID
		log.Infof("[FLOW-7-REQUEST] ConnContext found, DeviceID: '%s'", deviceID)
	} else {
		log.Warnf("[FLOW-7-REQUEST] ERROR: ConnContext is nil!")
	}

	// Always log request for debugging
	log.Infof("[FLOW-7-REQUEST] Device_id for request: '%s', %s %s", deviceID, flow.Request.Method, flow.Request.URL.String())

	// If no device_id, this is not an authenticated device connection
	// You can choose to allow or block - for now, we'll allow
	if deviceID == "" {
		log.Debugf("[REQUEST] No device_id for request: %s %s (allowing request)", flow.Request.Method, flow.Request.URL.String())
		return
	}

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
// Returns true if the domain is in the blocked list for this device
func shouldBlockDomain(deviceID, hostname string) bool {
	// Get blocked domains for this device_id
	blockedDomains, exists := blockedDomainsMap[deviceID]
	if !exists {
		return false // No blocking rules for this device
	}

	// Check if hostname is in the blocked list
	for _, blockedDomain := range blockedDomains {
		if hostname == blockedDomain {
			return true
		}
	}

	return false
}

// blockedDomainsMap maps device_id to list of blocked domains
// TODO: Replace with database/API lookup
var blockedDomainsMap = map[string][]string{
	"asdfg-1234-12345-123asd": {
		"example.com",
		"xecurify.com",
		// Add more blocked domains for this device_id
	},
	// Add more device_ids and their blocked domains
}

// blockPageHTML is the HTML template for blocked page
const blockPageHTML = `<!DOCTYPE html>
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
        .blocked-container {
            background-color: white;
            border-radius: 10px;
            padding: 30px;
            max-width: 600px;
            margin: 0 auto;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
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
    <div class="blocked-container">
        <h1>Access Blocked</h1>
        <p>The domain <strong>%s</strong> has been blocked for device <strong>%s</strong>.</p>
        <p>Please contact your administrator if you believe this is an error.</p>
    </div>
</body>
</html>`
