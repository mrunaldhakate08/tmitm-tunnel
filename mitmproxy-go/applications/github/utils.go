package github

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
	"net/http"
	"regexp"
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

func isLoginCondition(input string) bool {
	logger.Info("Checking login condition regex for Github")
	logger.Debug("Regex Input: %s", input)

	regexPattern1 := `^\/enterprises\/[^\/]+\/saml/consume`
	match1, err1 := regexp.MatchString(regexPattern1, input)
	if err1 != nil {
		logger.Error("Regex match error - Input: %s, Error: %v", input, err1)
		match1 = false
	}
	logger.Debug("Regex Match Result: %v", match1)
	return match1
}

func loginCondition(flow *proxy.Flow) bool {
	logger.Info("Evaluating login condition for GitHub")
	if flow.Request.URL.Host == "github.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/enterprises") &&
		strings.Contains(flow.Request.URL.String(), "/saml/consume") &&
		isLoginCondition(flow.Request.URL.Path) && flow.Request.Header.Get("origin") != "https://github.com" {
		logger.Info("GitHub login condition matched")
		logger.Debug("Request URL: %s, Headers: %v", flow.Request.URL.String(), flow.Request.Header)
		return true
	}
	logger.Info("GitHub login condition not matched")
	logger.Debug("Request URL: %s, Headers: %v", flow.Request.URL.String(), flow.Request.Header)
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/github"
	packageName = "github"
	casbAppName = "github"
)
