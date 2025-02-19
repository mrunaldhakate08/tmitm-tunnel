package asana

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
)

func RequestModifier(flow *proxy.Flow) {
	flow.Request.Header.Add("X-Forwarded-For", utility.GetClientIp(flow))
	BaseControllerAsana(flow, "request")

}
