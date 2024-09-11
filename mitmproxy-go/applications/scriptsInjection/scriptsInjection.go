package scriptsinjection

import (
	"bytes"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ScriptInjections(flow *proxy.Flow, findbytes, bodyBytes []byte, replacementBodyByteArr [][]byte) []byte {
	for replacement := range replacementBodyByteArr {
		bodyBytes = bytes.ReplaceAll(bodyBytes, findbytes, replacementBodyByteArr[replacement])
	}
	return bodyBytes
}
