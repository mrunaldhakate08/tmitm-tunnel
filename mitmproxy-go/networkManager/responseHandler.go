package networkManager

import (
	"mitmproxy-go/applications"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *ResponseModifier) Response(flow *proxy.Flow) {
	logger.Info("Starting response handler processing, URL: %s", flow.Request.URL.String())
	logger.Debug("Response details - Method: %s, URL: %s, Host: %s",
		flow.Request.Method,
		flow.Request.URL.String(),
		flow.Request.URL.Host,
	)

	applications.ApplicationSelectorResponse(flow)

	logger.Info("Response handler processing completed successfully, URL: %s", flow.Request.URL.String())
}
