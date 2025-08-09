package valgenesis

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting valgenesis response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v",
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling valgenesis base controller for response cycle")

	BaseControllerValgenesis(flow, "response")
	logger.Debug("Modified Response Headers: %v", flow.Response.Header)
	logger.Info("Valgenesis response modification completed")
}
