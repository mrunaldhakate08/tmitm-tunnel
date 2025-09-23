package atlassian

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger := flow.Log
	logger.Info("Starting Atlassian response modification, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Response details - StatusCode: %d, URL: %s", flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerAtlassian(flow, "response")
	logger.Info("Atlassian response modification completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
