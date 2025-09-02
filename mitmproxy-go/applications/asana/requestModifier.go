package asana

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for Asana, URL: %s", flow.Request.URL.String())
	
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)

	BaseControllerAsana(flow, "request")

	logger.Info("Request modifier completed for Asana, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}
