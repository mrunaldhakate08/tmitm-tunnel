package figma

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"regexp"
)

func loginCondition(flow *proxy.Flow) bool {
	logger.Info("Checking login condition for Figma")
	logger.Debug("Login condition details - Host: %s, Method: %s, Path: %s", flow.Request.URL.Host, flow.Request.Method, flow.Request.URL.Path)

	regexPattern := regexp.MustCompile(`^/saml/\d+/consume$`)

	if flow.Request.URL.Host == "www.figma.com" &&
		flow.Request.Method == http.MethodPost &&
		regexPattern.MatchString(flow.Request.URL.Path) {
		logger.Info("Login condition matched for Figma")
		return true
	}
	logger.Info("Login condition not matched for Figma")
	return false
}
