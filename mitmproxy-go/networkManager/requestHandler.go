package networkManager

import (
	"fmt"
	"mitmproxy-go/applications"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *RequestModifier) Request(flow *proxy.Flow) {
	fmt.Println("FLow")
	applications.ApplicationSelectorRequest(flow)
}
