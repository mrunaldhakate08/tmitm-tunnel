package valgenesis

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for valgenesis, URL: %s", flow.Request.URL.String())

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added to request - Headers: %v", flow.Request.Header)

	BaseControllerValgenesis(flow, "request")

	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Removed access token from request and request modifier flow completed for valgenesis, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
