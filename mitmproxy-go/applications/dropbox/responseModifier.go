package dropbox

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerDropbox(flow, "response")
}
