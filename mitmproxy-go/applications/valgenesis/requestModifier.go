package valgenesis

import (
	"fmt"
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	BaseControllerValgenesis(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)

	fmt.Println("RequestHeader: ", flow.Request.Header)
}
