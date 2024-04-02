package office365

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Office365 | Resp Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
	BaseControllerOffice365(flow, "response")
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Office365 | Resp End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
}
