package valgenesis

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/utility"
	"fmt"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	fmt.Println("loginCondition fn initiated")
	fmt.Println(flow.Request.URL, " -->  ", flow.Request.Header)
	if strings.HasSuffix(flow.Request.URL.Path, "/SSO/SSOService.aspx") && flow.Request.Method == http.MethodPost && flow.Request.Header.Get("x-requested-with") != "XMLHttpRequest" {
		fmt.Println("loginCondition")
		return true
	}
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/valgenesis"
	packageName = "valgenesis"
	casbAppName = "valgenesis"
)
