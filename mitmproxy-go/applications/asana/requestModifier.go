package asana

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for Asana")
	logger.Debug("Request details - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)
	
	logger.Debug("Adding X-Forwarded-For header - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)

	logger.Info("Calling Asana base controller for request cycle")
	BaseControllerAsana(flow, "request")

	logger.Debug("Request Header after Asana BaseController call: %v", flow.Request.Header)
	logger.Info("Request modifier completed for Asana")
}
