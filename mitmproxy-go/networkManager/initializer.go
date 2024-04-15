package networkManager

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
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
