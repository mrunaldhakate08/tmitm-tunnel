package wrike

import (
	"agent-mitmproxy-go/applications/cookieManager"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/storage/localStorage"
)

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", localStorage.DeviceIp())
	BaseControllerWrike(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)
}
