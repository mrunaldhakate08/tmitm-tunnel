package asana

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	logger.Info("Checking login condition for Asana")
	logger.Debug("Login condition details - URL: %s, Method: %s, Host: %s", flow.Request.URL.String(), flow.Request.Method, flow.Request.URL.Host)

	if flow.Request.URL.Host == "app.asana.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/-/saml/consume") {
		logger.Info("Login condition met for Asana - URL contains /-/saml/consume")
		return true
	}
	logger.Info("Login condition not met for Asana")
	return false
}
