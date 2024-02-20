package atlassian

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  ATLASSIAN | Resp Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
	BaseControllerAtlassian(flow, "response")
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  ATLASSIAN | Resp End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
}
