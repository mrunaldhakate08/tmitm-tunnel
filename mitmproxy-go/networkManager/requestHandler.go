package networkManager

import (
	"mitmproxy-go/applications"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *RequestModifier) Request(flow *proxy.Flow) {
	funcName := "func (a *RequestModifier) Request(flow *proxy.Flow)"
	// global debugger mode logger
	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/requestHandler.go", packageName, funcName, map[string]interface{}{
			"url":             flow.Request.URL,
			"request-headers": flow.Request.Header,
			"request-body":    string(flow.Request.Body),
		}, "Debugger logs - Before performing operations")
	}

	if flow.Request.Header.Get("mo-access-auth") == "" {
		flow.ConnContext.ClientConn.Conn.Close()
		flow.ConnContext.ServerConn.Conn.Close()
	
	} else {
		applications.ApplicationSelectorRequest(flow)
	}

	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/requestHandler.go", packageName, funcName, map[string]interface{}{
			"url":             flow.Request.URL,
			"request-headers": flow.Request.Header,
			"request-body":    string(flow.Request.Body),
		}, "Debugger logs - After performing operations")
	}
}
