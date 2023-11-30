package networkManager

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func (a *ResponseModifier) Response(flow *proxy.Flow) {
	fmt.Println(flow.Request)
	flow.Request.Header.Add("X-Access-Auth", "Weeeeeeeeeeeeeee")
	fmt.Println(flow.Request.Header)
	fmt.Println(flow.Request.URL.RawQuery)
}
