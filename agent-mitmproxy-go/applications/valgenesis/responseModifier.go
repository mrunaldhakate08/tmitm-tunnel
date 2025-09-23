package valgenesis

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerValgenesis(flow, "response")
}
