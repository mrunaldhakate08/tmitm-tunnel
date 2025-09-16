package figma

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for Figma, URL: %s", flow.Request.URL.String())
	logger.Debug("Request details - Method: %s, URL: %s", flow.Request.Method, flow.Request.URL.String())
	
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)

	BaseControllerFigma(flow, "request")

	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Request modifier completed for Figma, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}
