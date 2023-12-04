package networkManager

import (
	"mitmproxy-go/applications"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *ResponseModifier) Response(flow *proxy.Flow) {
	applications.ApplicationSelectorResponse(flow)
}
