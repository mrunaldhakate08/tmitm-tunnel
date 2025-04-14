package office365

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerOffice365(flow, "response")
}
