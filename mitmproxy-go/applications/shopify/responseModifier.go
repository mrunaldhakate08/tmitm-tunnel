package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ResponseModifier(flow *proxy.Flow) {
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Resp Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

	HandleShopifyCASBResponse(flow)
	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Resp End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")
}
