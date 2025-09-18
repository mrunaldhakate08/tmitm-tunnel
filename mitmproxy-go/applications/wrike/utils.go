package wrike

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	logger := flow.Log
	logger.Info("Checking login condition for wrike, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request details - URL: %s, Method: %s, Host: %s", flow.Request.URL.Path, flow.Request.Method, flow.Request.URL.Host)
	if strings.HasPrefix(flow.Request.URL.Path, "/saml/SSO") && (flow.Request.Method == http.MethodPost && flow.Request.URL.Host == "www.wrike.com" || flow.Request.Method == http.MethodPost && flow.Request.URL.Host == "login.wrike.com") {
		logger.Info("Login condition met for wrike")
		return true
	}
	logger.Info("Login condition not met for wrike, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return false
}
