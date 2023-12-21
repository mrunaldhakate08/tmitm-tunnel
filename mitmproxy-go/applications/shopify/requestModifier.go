package shopify

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Req Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)

	BaseControllerShopify(flow, "request")

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Req End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

}
