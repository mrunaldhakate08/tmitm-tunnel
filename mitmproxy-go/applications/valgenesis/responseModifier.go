package valgenesis

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting valgenesis response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s",
		flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerValgenesis(flow, "response")
	logger.Info("Valgenesis response modification completed")
}
