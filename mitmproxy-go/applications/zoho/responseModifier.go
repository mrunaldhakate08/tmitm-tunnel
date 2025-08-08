package zoho

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting zoho response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v",
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling zoho base controller for response cycle")

	BaseControllerZoho(flow, "response")

	logger.Debug("Modified Response Headers: %v", flow.Response.Header)
	logger.Info("Zoho response modification completed")
}
