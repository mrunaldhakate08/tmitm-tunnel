package deafult_application

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	fmt.Println(flow.ConnContext.ClientConn.Conn.RemoteAddr().String())

	fmt.Println(flow.Request.Header)
}
