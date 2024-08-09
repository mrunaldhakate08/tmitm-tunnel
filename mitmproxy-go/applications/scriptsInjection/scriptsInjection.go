package scriptsinjection

import (
	"bytes"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

func ScriptInjections(flow *proxy.Flow, findbytes, bodyBytes []byte, replacementBodyByteArr [][]byte) []byte {
	for replacement := range replacementBodyByteArr {
		bodyBytes = bytes.ReplaceAll(bodyBytes, findbytes, replacementBodyByteArr[replacement])
	}
	updateHeaders(flow)
	return bodyBytes
}

func updateHeaders(flow *proxy.Flow) {
	updateCSPHeaders(flow)
}

func updateCSPHeaders(flow *proxy.Flow) {
	csp := flow.Response.Header.Get("Content-Security-Policy")
	proxyHost := envConfig.RetrieveServerConfig().ReverseProxyHost
	if strings.TrimSpace(csp) != "" {
		scriptSrcRegex := regexp.MustCompile(`script-src [^;]+`)
		scriptSrcMatch := scriptSrcRegex.FindString(csp)

		// Add the proxy host to the `script-src` directive
		updatedScriptSrc := scriptSrcMatch + " " + proxyHost + " 'nonce-r35tr16t'"
		// Replace the old `script-src` directive with the updated one
		csp = scriptSrcRegex.ReplaceAllString(csp, updatedScriptSrc)
	}

	modifiedCSP := strings.ReplaceAll(csp, "'strict-dynamic'", "")
	flow.Response.Header.Set("Content-Security-Policy", modifiedCSP)
}
