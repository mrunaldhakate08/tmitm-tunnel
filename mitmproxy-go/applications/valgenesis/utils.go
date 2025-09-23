package valgenesis

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"strings"
)

func loginCondition(flow *proxy.Flow) bool {
	logger := flow.Log
	logger.Info("Checking login condition for valgenesis, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Request details - URL: %s, Method: %s, Header: %v", flow.Request.URL.Path, flow.Request.Method, flow.Request.Header)
	if strings.HasSuffix(flow.Request.URL.Path, "/SSO/SSOService.aspx") && flow.Request.Method == http.MethodPost && flow.Request.Header.Get("x-requested-with") != "XMLHttpRequest" {
		logger.Info("Login condition met for valgenesis")
		return true
	}
	logger.Info("Login condition not met for valgenesis, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return false
}
