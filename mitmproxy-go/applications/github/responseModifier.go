package github

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting Github response modification, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Response details - StatusCode: %d, URL: %s",
		flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerGithub(flow, "response")
	logger.Info("Github response modification completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
