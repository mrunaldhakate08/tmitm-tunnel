package office365

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for office365")
	logger.Debug("Request details - Method: %s, URL: %s", flow.Request.Method, flow.Request.URL.String())

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)

	BaseControllerOffice365(flow, "request")

	logger.Info("Request modifier completed for office365")
}
