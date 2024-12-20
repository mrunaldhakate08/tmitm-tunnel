package zoho

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

type ZohoApplicationSelector struct{}

var applicationKeys = map[*regexp.Regexp]string{
	regexp.MustCompile(`^workdrive\.zoho\.[a-z]{2,}$`): "workdrive",
	regexp.MustCompile(`^sheet\.zoho\.[a-z]{2,}$`):     "sheet",
	regexp.MustCompile(`^writer\.zoho\.[a-z]{2,}$`):    "writer",
	regexp.MustCompile(`^show\.zoho\.[a-z]{2,}$`):      "show",
	regexp.MustCompile(`^cliq\.zoho\.[a-z]{2,}$`):      "cliq",
	regexp.MustCompile(`^mail\.zoho\.[a-z]{2,}$`):      "mail",
	regexp.MustCompile(`^contacts\.zoho\.[a-z]{2,}$`):  "contacts",
	regexp.MustCompile(`^meeting\.zoho\.[a-z]{2,}$`):   "meeting",
	regexp.MustCompile(`^people\.zoho\.[a-z]{2,}$`):    "people",
	regexp.MustCompile(`^notebook\.zoho\.[a-z]{2,}$`):  "notebook",
	regexp.MustCompile(`^sign\.zoho\.[a-z]{2,}$`):      "sign",
}

func getAppNameWithDomain(host string) string {
	for pattern, appName := range applicationKeys {
		if pattern.MatchString(host) {
			return appName
		}
	}
	return "public"
}

func getAppNameWithPathPatterns(flow *proxy.Flow) string {
	urlSegments := strings.Split(strings.Trim(flow.Request.URL.Path, "/"), "/")
	if len(urlSegments) > 0 {
		for pattern, appName := range applicationKeys {
			if pattern.MatchString(flow.Request.URL.Host) {
				return appName
			}
		}
	}
	return ""
}

func (g ZohoApplicationSelector) SelectApplication(flow *proxy.Flow) string {
	appname := getAppNameWithPathPatterns(flow)
	if appname == "" {
		appname = getAppNameWithDomain(flow.Request.URL.Host)
	}
	return appname
}
