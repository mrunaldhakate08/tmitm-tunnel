package deafult_application

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func RequestModifier(flow *proxy.Flow) {
	//CustomResponse(flow)
	// Check For The Host Name for this
	fmt.Println(flow.ConnContext.ClientConn.Conn.RemoteAddr().String())
}
