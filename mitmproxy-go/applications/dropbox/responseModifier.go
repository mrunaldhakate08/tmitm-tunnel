package dropbox

import (
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	server_log_recorder.SetRequestID("pending")
	
	server_log_recorder.Info("Starting Dropbox response modification - Status: %d, URL: %s", 
		flow.Response.StatusCode, flow.Request.URL.String())
	
	server_log_recorder.Debug("Calling dropbox base controller for response cycle")
	BaseControllerDropbox(flow, "response")
	
	server_log_recorder.Info("Dropbox response modification completed")
}
