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
	regexp.MustCompile(`^workdrive\.zoho\.[a-z]{2,}$`):     "workdrive",
	regexp.MustCompile(`^sheet\.zoho\.[a-z]{2,}$`):         "sheet",
	regexp.MustCompile(`^writer\.zoho\.[a-z]{2,}$`):        "writer",
	regexp.MustCompile(`^connect\.zoho\.[a-z]{2,}$`):       "connect",
	regexp.MustCompile(`^show\.zoho\.[a-z]{2,}$`):          "show",
	regexp.MustCompile(`^cliq\.zoho\.[a-z]{2,}$`):          "cliq",
	regexp.MustCompile(`^mail\.zoho\.[a-z]{2,}$`):          "mail",
	regexp.MustCompile(`^contacts\.zoho\.[a-z]{2,}$`):      "contacts",
	regexp.MustCompile(`^meeting\.zoho\.[a-z]{2,}$`):       "meeting",
	regexp.MustCompile(`^people\.zoho\.[a-z]{2,}$`):        "people",
	regexp.MustCompile(`^notebook\.zoho\.[a-z]{2,}$`):      "notebook",
	regexp.MustCompile(`^sign\.zoho\.[a-z]{2,}$`):          "sign",
	regexp.MustCompile(`^payroll\.zoho\.[a-z]{2,}$`):       "payroll",
	regexp.MustCompile(`^contracts\.zoho\.[a-z]{2,}$`):     "contracts",
	regexp.MustCompile(`^pagesense\.zoho\.[a-z]{2,}$`):     "pagesense",
	regexp.MustCompile(`^desk\.zoho\.[a-z]{2,}$`):          "desk",
	regexp.MustCompile(`^lens\.zoho\.[a-z]{2,}$`):          "lens",
	regexp.MustCompile(`^subscriptions\.zoho\.[a-z]{2,}$`): "subscriptions",
	regexp.MustCompile(`^books\.zoho\.[a-z]{2,}$`):         "books",
	regexp.MustCompile(`^checkout\.zoho\.[a-z]{2,}$`):      "checkout",
	regexp.MustCompile(`^expense\.zoho\.[a-z]{2,}$`):       "expense",
	regexp.MustCompile(`^invoice\.zoho\.[a-z]{2,}$`):       "invoice",
	regexp.MustCompile(`^inventory\.zoho\.[a-z]{2,}$`):     "inventory",
	regexp.MustCompile(`^recruit\.zoho\.[a-z]{2,}$`):       "recruit",
	regexp.MustCompile(`^analytics\.zoho\.[a-z]{2,}$`):     "analytics",
	regexp.MustCompile(`^creator\.zoho\.[a-z]{2,}$`):       "creator",
	regexp.MustCompile(`^dataprep\.zoho\.[a-z]{2,}$`):      "dataprep",
	regexp.MustCompile(`^flow\.zoho\.[a-z]{2,}$`):          "flow",
	regexp.MustCompile(`^crm\.zoho\.[a-z]{2,}$`):           "crm",
	regexp.MustCompile(`^workdrive\.zoho\.[a-z]{2,}$`):     "workdrive",
	regexp.MustCompile(`^sheet\.zoho\.[a-z]{2,}$`):         "sheet",
	regexp.MustCompile(`^writer\.zoho\.[a-z]{2,}$`):        "writer",
	regexp.MustCompile(`^show\.zoho\.[a-z]{2,}$`):          "show",
	regexp.MustCompile(`^cliq\.zoho\.[a-z]{2,}$`):          "cliq",
	regexp.MustCompile(`^mail\.zoho\.[a-z]{2,}$`):          "mail",
	regexp.MustCompile(`^contacts\.zoho\.[a-z]{2,}$`):      "contacts",
	regexp.MustCompile(`^meeting\.zoho\.[a-z]{2,}$`):       "meeting",
	regexp.MustCompile(`^people\.zoho\.[a-z]{2,}$`):        "people",
	regexp.MustCompile(`^notebook\.zoho\.[a-z]{2,}$`):      "notebook",
	regexp.MustCompile(`^sign\.zoho\.[a-z]{2,}$`):          "sign",
	regexp.MustCompile(`^bigin\.zoho\.[a-z]{2,}$`):         "bigin",
	regexp.MustCompile(`^bookings\.zoho\.[a-z]{2,}$`):      "bookings",
	regexp.MustCompile(`^commerce\.zoho\.[a-z]{2,}$`):      "commerce",
	regexp.MustCompile(`^salesIQ\.zoho\.[a-z]{2,}$`):       "salesIQ",
	regexp.MustCompile(`^backstage\.zoho\.[a-z]{2,}$`):     "backstage",
	regexp.MustCompile(`^forms\.zoho\.[a-z]{2,}$`):         "forms",
	regexp.MustCompile(`^landing\.zoho\.[a-z]{2,}$`):       "landing",
	regexp.MustCompile(`^marketing\.zoho\.[a-z]{2,}$`):     "marketing",
	regexp.MustCompile(`^sites\.zoho\.[a-z]{2,}$`):         "sites",
	regexp.MustCompile(`^campaigns\.zoho\.[a-z]{2,}$`):     "campaigns",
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
