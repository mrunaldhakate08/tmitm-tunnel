package valgenesis

import (
	"agent-mitmproxy-go/applications/cookieManager"
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"fmt"
)

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	BaseControllerValgenesis(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)

	fmt.Println("RequestHeader: ", flow.Request.Header)
}
