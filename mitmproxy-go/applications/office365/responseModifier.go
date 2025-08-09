package office365

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting office365 response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v",
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling office365 base controller for response cycle")

	BaseControllerOffice365(flow, "response")
	logger.Debug("Modified Response Headers: %v", flow.Response.Header)
	logger.Info("Office365 response modification completed")
}
