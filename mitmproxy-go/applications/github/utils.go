package github

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/http"
	"regexp"
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

func isLoginCondition(input string) bool {

	regexPattern1 := `^\/enterprises\/[^\/]+\/saml/consume`
	match1, err1 := regexp.MatchString(regexPattern1, input)
	if err1 != nil {
		match1 = false
	}

	return match1
}

func loginCondition(flow *proxy.Flow) bool {
	if flow.Request.URL.Host == "github.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/enterprises") &&
		strings.Contains(flow.Request.URL.String(), "/saml/consume") &&
		isLoginCondition(flow.Request.URL.Path) && flow.Request.Header.Get("origin") != "https://github.com" {
		return true
	}
	return false
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/github"
	packageName = "github"
	casbAppName = "github"
)
