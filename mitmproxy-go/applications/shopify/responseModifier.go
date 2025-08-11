package shopify

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	logger.Info("Starting shopify response modification")
	logger.Debug("Response details - StatusCode: %d, URL: %s, ResponseHeader: %v",
		flow.Response.StatusCode, flow.Request.URL.String(), flow.Response.Header)
	logger.Info("Calling shopify base controller for response cycle")

	BaseControllerShopify(flow, "response")
	logger.Debug("Modified Response Headers: %v", flow.Response.Header)
	logger.Info("Shopify response modification completed")
}
