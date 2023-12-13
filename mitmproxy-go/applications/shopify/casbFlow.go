package shopify

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"strings"
)

func HandleShopifyCASBRequest(flow *proxy.Flow) {

	UpdateShopifyCASBRequestCookies(flow)
}

func UpdateShopifyCASBRequestCookies(flow *proxy.Flow) {
	// Access Restriction Flow Needed to be added in it

	if len(flow.Request.Header["Cookie"]) > 0 {
		CookiesMap := utility.ConvertRequestCookieStringToMapCASB(flow.Request.Header.Get("Cookie"))
		finalCookieValue := utility.JoinRequestCookiesStringCASB(CookiesMap)

		flow.Request.Header.Del("Cookie")
		flow.Request.Header.Add("Cookie", finalCookieValue)
	}
}

func HandleShopifyCASBResponse(flow *proxy.Flow) {

	UpdateShopifyCASBResponseCookies(flow)
}

func UpdateShopifyCASBResponseCookies(flow *proxy.Flow) {
	if strings.Contains(flow.Request.URL.Host, ".shopify.com") {
		updatedCookie, updateCookieCheck := utility.UpdateResponseCookieArrCASB(flow.Response.Header["Set-Cookie"])
		if updateCookieCheck {
			flow.Response.Header.Del("Set-Cookie")
			for j := 0; j < len(updatedCookie); j++ {
				flow.Response.Header.Add("Set-Cookie", updatedCookie[j])
			}

		}
	}
}
