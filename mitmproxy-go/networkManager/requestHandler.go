package networkManager

import (
	"mitmproxy-go/applications"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *RequestModifier) Request(flow *proxy.Flow) {
	logger.SetRequestIDAndUUID(envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "")
	
	logger.Info("Starting request handler processing")
	logger.Debug("Request details - Method: %s, URL: %s, Host: %s", 
		flow.Request.Method, 
		flow.Request.URL.String(), 
		flow.Request.URL.Host,
	)

	applications.ApplicationSelectorRequest(flow)

	logger.Info("Request handler processing completed successfully")
}
