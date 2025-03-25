package figma

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"regexp"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/figma"
	packageName = "figma"
	casbAppName = "figma"
)

func loginCondition(flow *proxy.Flow) bool {
	regexPattern := regexp.MustCompile(`^.*\/saml\/\d+\/consume$`)

	if flow.Request.URL.Host == "figma.com" &&
		flow.Request.Method == http.MethodPost &&
		regexPattern.MatchString(flow.Request.URL.Path) {
		return true
	}
	return false
}
