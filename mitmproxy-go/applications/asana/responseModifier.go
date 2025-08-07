package asana

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Asana response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v", 
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling Asana base controller for response cycle")

	BaseControllerAsana(flow, "response")

	logger.Debug("Response Header after Asana BaseController call: %v", flow.Response.Header)
	logger.Info("Asana response modification completed")

}
