package networkManager

import (
	"mitmproxy-go/applications"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *ResponseModifier) Response(flow *proxy.Flow) {
	logger.SetRequestID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
	
	logger.Info("Starting response handler processing")
	logger.Debug("Response details - Method: %s, URL: %s, Host: %s, StatusCode: %d", 
		flow.Request.Method, 
		flow.Request.URL.String(), 
		flow.Request.URL.Host,
		flow.Response.StatusCode)

	logger.Debug("Response details before operations - Response headers: %+v, Response body: %s", flow.Response.Header, string(flow.Response.Body))

	logger.Info("Calling application selector for response processing")
	applications.ApplicationSelectorResponse(flow)
	logger.Info("Application selector response processing completed")

	logger.Debug("Response details after operations - Response headers: %+v, Response body: %s", flow.Response.Header, string(flow.Response.Body))

	logger.Info("Response handler processing completed successfully - StatusCode: %d", flow.Response.StatusCode)
}
