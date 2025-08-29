package github

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for Github, URL: %s", flow.Request.URL.String())

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)

	BaseControllerGithub(flow, "request")

	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Access token removed from request and request modifier completed for Github, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}
