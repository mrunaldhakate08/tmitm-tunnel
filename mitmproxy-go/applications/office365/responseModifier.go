package office365

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting office365 response modification, URL: %s", flow.Request.URL.String())
	logger.Debug("Response details - StatusCode: %d, URL: %s", flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerOffice365(flow, "response")
	logger.Info("Office365 response modification completed, URL: %s", flow.Request.URL.String())
}
