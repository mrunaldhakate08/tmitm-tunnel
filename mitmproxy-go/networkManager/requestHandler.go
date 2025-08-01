package networkManager

import (
	"mitmproxy-go/applications"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *RequestModifier) Request(flow *proxy.Flow) {
	logger.SetRequestID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId)
	
	logger.Info("Starting request handler processing")
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s", 
		flow.Request.Method, 
		flow.Request.URL.String(), 
		flow.Request.URL.Host)

	logger.Debug("Request details before operations - Request headers: %+v, Request body: %s", flow.Request.Header, string(flow.Request.Body))

	logger.Info("Calling application selector for request processing")
	applications.ApplicationSelectorRequest(flow)
	logger.Info("Application selector request processing completed")

	logger.Debug("Request details after operations - Request headers: %+v, Request body: %s", flow.Request.Header, string(flow.Request.Body))

	logger.Info("Request handler processing completed successfully")
}
