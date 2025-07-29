package networkManager

import (
	"agent-mitmproxy-go/applications"
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *ResponseModifier) Response(flow *proxy.Flow) {
	funcName := "func (a *ResponseModifier) Response(flow *proxy.Flow)"

	// global debugger mode logger
	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/responseHandler.go", packageName, funcName, map[string]interface{}{
			"url":              flow.Request.URL,
			"response-headers": flow.Request.Header,
		}, "Debugger logs - Before performing operations")
	}
	applications.ApplicationSelectorResponse(flow)

	// global debugger mode logger
	if envConfig.RetrieveServerConfig().EnableDebuggingMode {
		server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, filePath+"/responseHandler.go", packageName, funcName, map[string]interface{}{
			"url":              flow.Request.URL,
			"response-headers": flow.Request.Header,
		}, "Debugger logs - After performing operations")
	}
}
