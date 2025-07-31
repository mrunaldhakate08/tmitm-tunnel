package dropbox

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting Dropbox request modification - Method: %s, URL: %s", 
		flow.Request.Method, flow.Request.URL.String())
	
	logger.Debug("Adding X-Forwarded-For header - Remote address: %s", flow.Request.Raw().RemoteAddr)
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	
	logger.Debug("Calling dropbox base controller for request cycle")
	BaseControllerDropbox(flow, "request")
	
	logger.Debug("Removing access token from request headers")
	cookieManager.RemoveAccessTokenFromRequest(flow)
	
	logger.Info("Dropbox request modification completed")
}
