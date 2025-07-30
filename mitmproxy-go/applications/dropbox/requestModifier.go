package dropbox

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	server_log_recorder.SetRequestID("pending")
	
	server_log_recorder.Info("Starting Dropbox request modification - Method: %s, URL: %s", 
		flow.Request.Method, flow.Request.URL.String())
	
	server_log_recorder.Debug("Adding X-Forwarded-For header - Remote address: %s", flow.Request.Raw().RemoteAddr)
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	
	server_log_recorder.Debug("Calling dropbox base controller for request cycle")
	BaseControllerDropbox(flow, "request")
	
	server_log_recorder.Debug("Removing access token from request headers")
	cookieManager.RemoveAccessTokenFromRequest(flow)
	
	server_log_recorder.Info("Dropbox request modification completed")
}
