package valgenesis

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for valgenesis")
	logger.Debug("Request details - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)

	logger.Debug("Adding X-Forwarded-For header - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("Request headers after modification - Headers: %v", flow.Request.Header)

	logger.Info("Calling valgenesis base controller for request cycle")
	BaseControllerValgenesis(flow, "request")
	logger.Debug("Request Header after valgenesis BaseController call: %v", flow.Request.Header)

	logger.Info("Removing access token from request header")
	cookieManager.RemoveAccessTokenFromRequest(flow)
	logger.Info("Removed access token from request and request modifier flow completed for valgenesis")
	logger.Debug("Request Header after request modifier flow completed for valgenesis: %v", flow.Request.Header)
}
