package shopify

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"strings"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Starting request modifier for shopify")
	logger.Debug("Request details - Method: %s, URL: %s, RequestHeader: %v", flow.Request.Method, flow.Request.URL.String(), flow.Request.Header)

	logger.Debug("Adding X-Forwarded-For header - RemoteAddress: %s", flow.Request.Raw().RemoteAddr)
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("Request headers after modification - Headers: %v", flow.Request.Header)

	logger.Info("Calling shopify base controller for request cycle")
	BaseControllerShopify(flow, "request")
	logger.Info("Request modifier completed for shopify")

	logger.Info("Removing access token from request")
	cookieManager.RemoveAccessTokenFromRequest(flow)

	// Read existing cookies
	cookies := flow.Request.Header.Get("Cookie")
	logger.Debug("Original cookies fetched for shopify - Cookies: %v", cookies)
	var newCookies []string

	for _, cookie := range strings.Split(cookies, "; ") {
		if !(strings.HasPrefix(cookie, "MOPROXY") || strings.HasPrefix(cookie, "MOUUID") || strings.HasPrefix(cookie, "MO_EMAIL=")) {
			newCookies = append(newCookies, cookie)
		}
	}

	// Set the updated cookies back in the request
	flow.Request.Header.Set("Cookie", strings.Join(newCookies, "; "))
	logger.Debug("Updated cookies for shopify - Cookies: %v", flow.Request.Header.Get("Cookie"))

	logger.Debug("Request headers before removing headers - Headers: %v", flow.Request.Header)
	flow.Request.Header.Del("MOUUID")
	flow.Request.Header.Del("MOUUID-Set-Value")
	flow.Request.Header.Del("Macaddress")
	flow.Request.Header.Del("Mo-X-Session-Key")
	flow.Request.Header.Del("Ostype")
	flow.Request.Header.Del("Mo-Access-Auth")
	flow.Request.Header.Del("MORCUID")
	logger.Debug("Request headers after removing headers - Headers: %v", flow.Request.Header)
	logger.Info("Request modifier completed for shopify")
}
