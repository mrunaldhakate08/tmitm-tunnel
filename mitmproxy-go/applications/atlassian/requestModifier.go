package atlassian

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  ATLASSIAN | Req Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)

	BaseControllerAtlassian(flow, "request")

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  ATLASSIAN | Req End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

}
