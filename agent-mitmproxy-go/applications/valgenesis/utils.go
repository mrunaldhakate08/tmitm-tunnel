package valgenesis

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/utility"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	if strings.HasSuffix(flow.Request.URL.Path, "/SSO/SSOService.aspx") && flow.Request.Method == http.MethodPost && flow.Request.Header.Get("x-requested-with") != "XMLHttpRequest" {
		return true
	}
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/valgenesis"
	packageName = "valgenesis"
	casbAppName = "valgenesis"
)
