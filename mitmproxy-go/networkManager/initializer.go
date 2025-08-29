package networkManager

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

type RequestModifier struct {
	proxy.BaseAddon
}

type ResponseModifier struct {
	proxy.BaseAddon
}
