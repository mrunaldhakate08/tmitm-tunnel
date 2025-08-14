package dropbox

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting Dropbox request modification")
	logger.Debug("Request details - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)
	
	logger.Debug("Adding X-Forwarded-For header - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("Request headers after modification - Headers: %v", flow.Request.Header)
	
	logger.Info("Calling dropbox base controller for request cycle")
	BaseControllerDropbox(flow, "request")
	logger.Debug("Request Header after dropbox BaseController call: %v", flow.Request.Header)
	
	logger.Info("Removing access token from request headers")
	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Access token removed from request and request modifier flow completed for Dropbox")
	logger.Debug("Request details after modification - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)
}
