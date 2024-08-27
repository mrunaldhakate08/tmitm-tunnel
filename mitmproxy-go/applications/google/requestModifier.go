package google

import (
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	BaseControllerGoogle(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)
}
