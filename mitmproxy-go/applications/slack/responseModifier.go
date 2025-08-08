package slack

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Slack response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v",
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)

	logger.Info("Calling Slack base controller for response cycle")

	BaseControllerSlack(flow, "response")
	logger.Debug("Response Header after Slack BaseController call: %v", flow.Response.Header)
	logger.Info("Slack response modification completed")
}
