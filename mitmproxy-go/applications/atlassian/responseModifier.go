package atlassian

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Atlassian response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v", 
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling Atlassian base controller for response cycle")

	BaseControllerAtlassian(flow, "response")

	logger.Debug("Modified Response Headers: %v", flow.Response.Header)
	logger.Info("Atlassian response modification completed")
}
