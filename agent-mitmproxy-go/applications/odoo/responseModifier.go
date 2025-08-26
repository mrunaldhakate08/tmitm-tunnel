package odoo

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	BaseControllerOdoo(flow, "response")
}
