package figma

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"regexp"
)

func loginCondition(flow *proxy.Flow) bool {
	logger := flow.Log
	logger.Info("Checking login condition for Figma, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("Login condition details - Host: %s, Method: %s, Path: %s", flow.Request.URL.Host, flow.Request.Method, flow.Request.URL.Path)

	regexPattern := regexp.MustCompile(`^/saml/\d+/consume$`)

	if flow.Request.URL.Host == "www.figma.com" &&
		flow.Request.Method == http.MethodPost &&
		regexPattern.MatchString(flow.Request.URL.Path) {
		logger.Info("Login condition matched for Figma, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
		return true
	}
	logger.Info("Login condition not matched for Figma, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	return false
}
