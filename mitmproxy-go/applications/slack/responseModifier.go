package slack

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Slack response modification, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Response details - StatusCode: %d, URL: %s",
		flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerSlack(flow, "response")
	logger.Info("Slack response modification completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
