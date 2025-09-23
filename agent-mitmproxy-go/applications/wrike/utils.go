package wrike

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/utility"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	if strings.HasPrefix(flow.Request.URL.Path, "/saml/SSO") && (flow.Request.Method == http.MethodPost && flow.Request.URL.Host == "www.wrike.com" || flow.Request.Method == http.MethodPost && flow.Request.URL.Host == "login.wrike.com") {
		return true
	}
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/wrike"
	packageName = "wrike"
	casbAppName = "wrike"
)
