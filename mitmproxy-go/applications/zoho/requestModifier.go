package zoho

import (
	"fmt"
	"mitmproxy-go/applications/cookieManager"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	fmt.Println("zoho in req", flow.Request.URL.String())
	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)
	BaseControllerZoho(flow, "request")
	cookieManager.RemoveAccessTokenFromRequest(flow)
}
