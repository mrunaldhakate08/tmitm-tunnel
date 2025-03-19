package figma

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/figma"
	packageName = "figma"
	casbAppName = "figma"
)

func loginCondition(flow *proxy.Flow) bool {
	if flow.Request.URL.Host == "figma.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/saml/consume") {
		return true
	}
	return false
}
