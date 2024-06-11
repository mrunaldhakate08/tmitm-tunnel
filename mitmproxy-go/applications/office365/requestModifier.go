package office365

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)

	BaseControllerOffice365(flow, "request")

}
