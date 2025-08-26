package google

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting Google request modification")
	
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)
	
	BaseControllerGoogle(flow, "request")
	
	cookieManager.RemoveAccessTokenFromRequest(flow)
	
	logger.Info("Access token removed from request and request modifier flow completed for Google")
}
