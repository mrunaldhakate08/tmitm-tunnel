package github

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"regexp"
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

func isLoginCondition(input string, logger *logger.Logger) bool {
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
	logger := flow.Log
	logger.Info("Evaluating login condition for GitHub, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("Request URL: %s, Origin: %s, Method: %s, Path: %s", flow.Request.URL.String(), flow.Request.Header.Get("Origin"), flow.Request.Method, flow.Request.URL.Path)
	if flow.Request.URL.Host == "github.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/enterprises") &&
		strings.Contains(flow.Request.URL.String(), "/saml/consume") &&
		isLoginCondition(flow.Request.URL.Path, logger) && flow.Request.Header.Get("origin") != "https://github.com" {
		logger.Info("GitHub login condition matched, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
		return true
	}
	logger.Info("GitHub login condition not matched, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	return false
}
