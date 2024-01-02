package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Resp Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
	BaseControllerShopify(flow, "response")
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Resp End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
}
