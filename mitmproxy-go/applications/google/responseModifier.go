package google

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Google response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v", 
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	
	logger.Info("Calling Google base controller for response cycle")
	BaseControllerGoogle(flow, "response")
	
	logger.Debug("Response Header after Google ResponseModifier flow: %v", flow.Response.Header)
	logger.Info("Google response modifier flow completed")
}
