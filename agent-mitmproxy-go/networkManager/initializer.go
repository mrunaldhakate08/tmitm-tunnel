package networkManager

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/utility"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/networkManager"
	packageName = "networkManager"
)

type RequestModifier struct {
	proxy.BaseAddon
}

type ResponseModifier struct {
	proxy.BaseAddon
}
