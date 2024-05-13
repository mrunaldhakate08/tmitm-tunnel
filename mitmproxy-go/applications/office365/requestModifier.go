package office365

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Office365 | Req Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)

	BaseControllerOffice365(flow, "request")

	fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  Office365 | Req End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

}
