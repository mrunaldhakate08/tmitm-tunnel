package figma

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for Figma")
	logger.Debug("Request details - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)
	
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)

	logger.Info("Calling Figma base controller for request cycle")
	BaseControllerFigma(flow, "request")

	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Access token removed from request for figma")

	logger.Info("Request modifier completed for Figma")
	logger.Debug("Request details after modification - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)
}
