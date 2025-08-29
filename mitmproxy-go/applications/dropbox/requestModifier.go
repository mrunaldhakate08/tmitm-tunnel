package dropbox

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting Dropbox request modification, URL: %s", flow.Request.URL.String())
	
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)
	
	BaseControllerDropbox(flow, "request")
	
	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Access token removed from request and request modifier flow completed for Dropbox, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
}
