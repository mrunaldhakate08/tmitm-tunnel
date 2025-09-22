package wrike

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerWrike(flow, "response")
}
