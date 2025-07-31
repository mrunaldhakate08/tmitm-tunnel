package dropbox

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	
	logger.Debug("Starting Dropbox response modification - Status: %d, URL: %s", 
		flow.Response.StatusCode, flow.Request.URL.String())
	
	logger.Info("Calling dropbox base controller for response cycle")
	BaseControllerDropbox(flow, "response")
	
	logger.Info("Dropbox response modification completed")
}
