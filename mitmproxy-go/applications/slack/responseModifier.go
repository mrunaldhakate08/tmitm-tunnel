package slack

import "mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerSlack(flow, "response")
}
