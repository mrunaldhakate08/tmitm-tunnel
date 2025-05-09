package figma

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerFigma(flow, "response")
}
