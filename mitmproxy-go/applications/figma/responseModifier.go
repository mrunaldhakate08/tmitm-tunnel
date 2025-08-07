package figma

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Figma response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v", 
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling Figma base controller for response cycle")

	BaseControllerFigma(flow, "response")

	logger.Debug("Response Header after Figma BaseController call: %v", flow.Response.Header)
	logger.Info("Figma response modification completed")
}
