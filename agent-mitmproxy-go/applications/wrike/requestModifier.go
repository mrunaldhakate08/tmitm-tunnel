package wrike

import (
	"agent-mitmproxy-go/applications/cookieManager"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	BaseControllerWrike(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)
}
