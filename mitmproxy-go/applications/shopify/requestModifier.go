package shopify

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"strings"
)

func RequestModifier(flow *proxy.Flow) {
	logger.Info("Request modifier flow initiated for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	logger.Debug("X-Forwarded-For header added to request - RemoteAddr: %s", flow.Request.Raw().RemoteAddr)

	BaseControllerShopify(flow, "request")

	cookieManager.RemoveAccessTokenFromRequest(flow)

	// Read existing cookies
	cookies := flow.Request.Header.Get("Cookie")
	logger.Info("Original cookies fetched for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	var newCookies []string

	for _, cookie := range strings.Split(cookies, "; ") {
		if !(strings.HasPrefix(cookie, "MOPROXY") || strings.HasPrefix(cookie, "MOUUID") || strings.HasPrefix(cookie, "MO_EMAIL=")) {
			newCookies = append(newCookies, cookie)
		}
	}

	// Set the updated cookies back in the request
	flow.Request.Header.Set("Cookie", strings.Join(newCookies, "; "))
	logger.Info("Updated original cookies for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	flow.Request.Header.Del("MOUUID")
	flow.Request.Header.Del("MOUUID-Set-Value")
	flow.Request.Header.Del("Macaddress")
	flow.Request.Header.Del("Mo-X-Session-Key")
	flow.Request.Header.Del("Ostype")
	flow.Request.Header.Del("Mo-Access-Auth")
	flow.Request.Header.Del("MORCUID")
	logger.Info("Request modifier flow completed for shopify, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
}
