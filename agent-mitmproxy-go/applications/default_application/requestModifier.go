package deafult_application

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"fmt"
)

func RequestModifier(flow *proxy.Flow) {
	fmt.Println(flow.ConnContext.ClientConn.Conn.RemoteAddr().String())

	fmt.Println(flow.Request.Header)
}
