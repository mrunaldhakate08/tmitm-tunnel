package figma

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"mitmproxy-go/loggerComponents/logger"
	"net/http"
	"regexp"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/figma"
	packageName = "figma"
	casbAppName = "figma"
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
	logger.Debug("Login condition not met for Figma - URL: %s, Method: %s, Host: %s", flow.Request.URL.String(), flow.Request.Method, flow.Request.URL.Host)
	return false
}
