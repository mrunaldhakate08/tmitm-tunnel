package dropbox

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	
	logger.Info("Starting Dropbox response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v", 
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	
	logger.Info("Calling dropbox base controller for response cycle")
	BaseControllerDropbox(flow, "response")
	logger.Debug("Response Header after dropbox BaseController call: %v", flow.Response.Header)
	
	logger.Info("Dropbox response modification completed")
}
