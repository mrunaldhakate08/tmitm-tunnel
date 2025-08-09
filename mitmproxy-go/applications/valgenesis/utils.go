package valgenesis

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	logger.Info("Checking login condition for valgenesis")
	logger.Debug("Request details - URL: %s, Method: %s, Header: %v", flow.Request.URL.Path, flow.Request.Method, flow.Request.Header)
	if strings.HasSuffix(flow.Request.URL.Path, "/SSO/SSOService.aspx") && flow.Request.Method == http.MethodPost && flow.Request.Header.Get("x-requested-with") != "XMLHttpRequest" {
		logger.Info("Login condition met for valgenesis")
		logger.Debug("Matched URL: %s, Method: %s, Header: %v", flow.Request.URL.Path, flow.Request.Method, flow.Request.Header)
		return true
	}
	logger.Info("Login condition not met for valgenesis")
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/valgenesis"
	packageName = "valgenesis"
	casbAppName = "valgenesis"
)
