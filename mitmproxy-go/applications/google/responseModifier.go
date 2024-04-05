package google

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	//fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  GOOGLE | Resp Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
	BaseControllerGOOGLE(flow, "response")
	//fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  GOOGLE | Resp End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
}
