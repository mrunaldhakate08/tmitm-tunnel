package scriptsinjection

import (
	"bytes"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ScriptInjections(flow *proxy.Flow, findbytes, bodyBytes []byte, replacementBodyByteArr [][]byte, uuid string, rcuid string) []byte {
	for replacement := range replacementBodyByteArr {
		bodyBytes = bytes.Replace(bodyBytes, findbytes, replacementBodyByteArr[replacement], 1)
	}
	return bodyBytes
}
