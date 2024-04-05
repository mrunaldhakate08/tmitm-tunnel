package google

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {

	//fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  GOOGLE | Req Start :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

	flow.Request.Header.Add("X-Forwarded-For", flow.Request.Raw().RemoteAddr)

	BaseControllerGOOGLE(flow, "request")

	//fmt.Println("::::::::::::::::::::::::::::::::::::::::::(  GOOGLE | Req End :    ", flow.Request.URL, "    )::::::::::::::::::::::::::::::::::::::::::\n")

}
