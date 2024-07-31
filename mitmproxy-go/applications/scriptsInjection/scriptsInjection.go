package scriptsinjection

import (
	"bytes"
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"strings"
)

func ScriptInjections(flow *proxy.Flow, headerInfo *serviceModels.HeaderInfo, replacementBodyByteArr [][]byte) {
	contentType := headerInfo.ContentType
	if strings.Contains(contentType, "text/html") {
		bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo)
		if err != nil {
			fmt.Println("Error occurred reading body.")
			return
		}
		if len(bodyBytes) > 0 {
			for replacement := range replacementBodyByteArr {
				bodyBytes = bytes.ReplaceAll(bodyBytes, []byte("</html>"), replacementBodyByteArr[replacement])
			}
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo)
		}
	}
}
