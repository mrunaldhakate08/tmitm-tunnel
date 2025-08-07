package asana

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/asana"
	packageName = "asana"
	casbAppName = "asana"
)

func loginCondition(flow *proxy.Flow) bool {
	logger.Info("Checking login condition for Asana")
	logger.Debug("Login condition details - URL: %s, Method: %s", flow.Request.URL.String(), flow.Request.Method)

	if flow.Request.URL.Host == "app.asana.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/-/saml/consume") {
		logger.Info("Login condition met for Asana - URL contains /-/saml/consume")
		return true
	}
	logger.Info("Login condition not met for Asana")
	logger.Debug("Login condition not met for Asana - URL: %s, Method: %s, Host: %s", flow.Request.URL.String(), flow.Request.Method, flow.Request.URL.Host)
	return false
}
