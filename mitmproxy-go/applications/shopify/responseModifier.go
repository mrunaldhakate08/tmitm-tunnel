package shopify

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Response modifier flow initiated for shopify, URL: %s", flow.Request.URL.String())
	logger.Debug("Response details - StatusCode: %d, URL: %s",
		flow.Response.StatusCode, flow.Request.URL.String())

	BaseControllerShopify(flow, "response")
	logger.Info("Response modifier flow completed for shopify, URL: %s", flow.Request.URL.String())
}
