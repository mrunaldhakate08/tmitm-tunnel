package asana

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Asana response modification, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Response details - StatusCode: %d, URL: %s", 
		flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerAsana(flow, "response")

	logger.Info("Asana response modification completed, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}
