package scriptsinjection

import (
	"bytes"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
)

func ScriptInjections(flow *proxy.Flow, findbytes, bodyBytes []byte, replacementBodyByteArr [][]byte, uuid string, rcuid string) []byte {
	logger := flow.Log
	logger.Info("Starting script injections, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("Script injections details - Findbytes Exists: %t, ReplacementBodyByteArr Exists: %t, BodyBytes Exists: %t", findbytes != nil, replacementBodyByteArr != nil, bodyBytes != nil)
	for replacement := range replacementBodyByteArr {
		bodyBytes = bytes.Replace(bodyBytes, findbytes, replacementBodyByteArr[replacement], 1)
	}
	logger.Info("Script injections completed, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	return bodyBytes
}
