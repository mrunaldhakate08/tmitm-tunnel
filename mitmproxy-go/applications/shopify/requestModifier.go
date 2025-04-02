package shopify

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"strings"
)

// func RequestModifier(flow *proxy.Flow) {
// 	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
// 	BaseControllerShopify(flow, "request")
// 	cookieManager.RemoveAccessTokenFromRequest(flow)
// 	//remove unnecessary cookies
// 	cookies := flow.Request.Header.Get("Cookie")

// }

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	BaseControllerShopify(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)

	// Read existing cookies
	cookies := flow.Request.Header.Get("Cookie")
	var newCookies []string

	// Split cookies and filter out "test", "test1", and "test2"
	for _, cookie := range strings.Split(cookies, "; ") {
		if !(strings.HasPrefix(cookie, "MOPROXYTOKEN-SHOPIFY=") || strings.HasPrefix(cookie, "MOUUID") || strings.HasPrefix(cookie, "MO_EMAIL=")) {
			newCookies = append(newCookies, cookie)
		}
	}

	// Set the updated cookies back in the request
	flow.Request.Header.Set("Cookie", strings.Join(newCookies, "; "))

	flow.Request.Header.Del("MOUUID")
	flow.Request.Header.Del("MOUUID-Set-Value")
	flow.Request.Header.Del("Macaddress")
	flow.Request.Header.Del("Mo-X-Session-Key")
	flow.Request.Header.Del("Ostype")
	flow.Request.Header.Del("Mo-Access-Auth")
}
