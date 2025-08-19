package zoho

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for zoho")
	logger.Debug("Request details - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added to request - Headers: %v", flow.Request.Header)

	BaseControllerZoho(flow, "request")

	logger.Info("Removing access token from request")
	cookieManager.RemoveAccessTokenFromRequest(flow)

	logger.Info("Access token removed from request and request modifier flow completed for zoho")
	logger.Debug("Request Header after request modifier flow completed for zoho: %v", flow.Request.Header)
}
