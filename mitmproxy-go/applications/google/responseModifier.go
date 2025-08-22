package google

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Google response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s", 
		flow.Response.StatusCode, flow.Request.URL.String())
	
	BaseControllerGoogle(flow, "response")
	
	logger.Info("Google response modifier flow completed")
}
