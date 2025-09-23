package zoho

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(flow *proxy.Flow) string
}

type ZohoApplicationSelector struct{}

var applicationKeys = map[*regexp.Regexp]string{
	regexp.MustCompile(`^sheet\.zoho\.[a-z]{2,}$`):                                          "sheet",
	regexp.MustCompile(`^writer\.zoho\.[a-z]{2,}$`):                                         "writer",
	regexp.MustCompile(`^connect\.zoho\.[a-z]{2,}$`):                                        "connect",
	regexp.MustCompile(`^show\.zoho\.[a-z]{2,}$`):                                           "show",
	regexp.MustCompile(`^cliq\.zoho\.[a-z]{2,}$`):                                           "cliq",
	regexp.MustCompile(`^mail\.zoho\.[a-z]{2,}$`):                                           "mail",
	regexp.MustCompile(`^contacts\.zoho\.[a-z]{2,}$`):                                       "contacts",
	regexp.MustCompile(`^meeting\.zoho\.[a-z]{2,}$`):                                        "meeting",
	regexp.MustCompile(`^people\.zoho\.[a-z]{2,}$`):                                         "people",
	regexp.MustCompile(`^notebook\.zoho\.[a-z]{2,}$`):                                       "notebook",
	regexp.MustCompile(`^sign\.zoho\.[a-z]{2,}$`):                                           "sign",
	regexp.MustCompile(`^payroll\.zoho\.[a-z]{2,}$`):                                        "payroll",
	regexp.MustCompile(`^contracts\.zoho\.[a-z]{2,}$`):                                      "contracts",
	regexp.MustCompile(`^pagesense\.zoho\.[a-z]{2,}$`):                                      "pagesense",
	regexp.MustCompile(`^desk\.zoho\.[a-z]{2,}$`):                                           "desk",
	regexp.MustCompile(`^lens\.zoho\.[a-z]{2,}$`):                                           "lens",
	regexp.MustCompile(`^subscriptions\.zoho\.[a-z]{2,}$`):                                  "subscriptions",
	regexp.MustCompile(`^books\.zoho\.[a-z]{2,}$`):                                          "books",
	regexp.MustCompile(`^checkout\.zoho\.[a-z]{2,}$`):                                       "checkout",
	regexp.MustCompile(`^expense\.zoho\.[a-z]{2,}$`):                                        "expense",
	regexp.MustCompile(`^invoice\.zoho\.[a-z]{2,}$`):                                        "invoice",
	regexp.MustCompile(`^inventory\.zoho\.[a-z]{2,}$`):                                      "inventory",
	regexp.MustCompile(`^recruit\.zoho\.[a-z]{2,}$`):                                        "recruit",
	regexp.MustCompile(`^analytics\.zoho\.[a-z]{2,}$`):                                      "analytics",
	regexp.MustCompile(`^creator\.zoho\.[a-z]{2,}$`):                                        "creator",
	regexp.MustCompile(`^dataprep\.zoho\.[a-z]{2,}$`):                                       "dataprep",
	regexp.MustCompile(`^flow\.zoho\.[a-z]{2,}$`):                                           "flow",
	regexp.MustCompile(`^crm\.zoho\.[a-z]{2,}$`):                                            "crm",
	regexp.MustCompile(`^social\.zoho\.[a-z]{2,}$`):                                         "social",
	regexp.MustCompile(`^survey\.zoho\.[a-z]{2,}$`):                                         "survey",
	regexp.MustCompile(`^thrive\.zoho\.[a-z]{2,}$`):                                         "thrive",
	regexp.MustCompile(`^learn\.zoho\.[a-z]{2,}$`):                                          "learn",
	regexp.MustCompile(`^projects\.zoho\.[a-z]{2,}$`):                                       "projects",
	regexp.MustCompile(`^sprints\.zoho\.[a-z]{2,}$`):                                        "sprints",
	regexp.MustCompile(`^teaminbox\.zoho\.[a-z]{2,}$`):                                      "teaminbox",
	regexp.MustCompile(`^vault\.zoho\.[a-z]{2,}$`):                                          "vault",
	regexp.MustCompile(`^bigin\.zoho\.[a-z]{2,}$`):                                          "bigin",
	regexp.MustCompile(`^bookings\.zoho\.[a-z]{2,}$`):                                       "bookings",
	regexp.MustCompile(`^commerce\.zoho\.[a-z]{2,}$`):                                       "commerce",
	regexp.MustCompile(`^salesIQ\.zoho\.[a-z]{2,}$`):                                        "salesIQ",
	regexp.MustCompile(`^backstage\.zoho\.[a-z]{2,}$`):                                      "backstage",
	regexp.MustCompile(`^forms\.zoho\.[a-z]{2,}$`):                                          "forms",
	regexp.MustCompile(`^landing\.zoho\.[a-z]{2,}$`):                                        "landing",
	regexp.MustCompile(`^marketing\.zoho\.[a-z]{2,}$`):                                      "marketing",
	regexp.MustCompile(`^sites\.zoho\.[a-z]{2,}$`):                                          "sites",
	regexp.MustCompile(`^campaigns\.zoho\.[a-z]{2,}$`):                                      "campaigns",
	regexp.MustCompile(`^workdrive\.zoho\.[a-z]{2,}$|^workdrivecallback\.zoho\.[a-z]{2,}$`): "workdrive",
	regexp.MustCompile(`^console\.catalyst\.zoho\.[a-z]{2,}$`):                              "catalyst",
	regexp.MustCompile(`^workerly\.zoho\.[a-z]{2,}$`):                                       "workerly",
	regexp.MustCompile(`^rpa\.zoho\.[a-z]{2,}$`):                                            "rpa",
	regexp.MustCompile(`^static\.zohocdn\.[a-z]{2,}$|^zmdownloadfree-accl\.zoho\.[a-z]{2,}$|^download-accl\.zoho\.[a-z]{2,}$|^download\.zoho\.[a-z]{2,}$`): "refererDomain",
}

func getAppNameWithDomain(host string, logger *logger.Logger) string {
	logger.Info("Zoho: Resolving application name from host")
	logger.Debug("Zoho: Host = %s", host)
	for pattern, appName := range applicationKeys {
		if pattern.MatchString(host) {
			logger.Debug("Zoho: Matched App = %s", appName)
			return appName
		}
	}
	logger.Info("Zoho: No application matched from host. Defaulting to 'public'")
	return "public"
}

func getAppNameWithPathPatterns(flow *proxy.Flow) string {
	logger := flow.Log
	logger.Info("Zoho: Resolving application using path patterns, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Zoho: Request URL = %s", flow.Request.URL.String())
	urlSegments := strings.Split(strings.Trim(flow.Request.URL.Path, "/"), "/")
	if len(urlSegments) > 0 {
		appName := getAppNameWithDomain(flow.Request.URL.Host, logger)
		if appName == "refererDomain" {
			referer := strings.Split(flow.Request.Header.Get("Referer"), "/")
			if len(referer) > 2 {
				logger.Debug("Zoho: Referer = %s", referer[2])
				return getAppNameWithDomain(referer[2], logger)
			}
		}
		logger.Debug("Zoho: Application name found = %s", appName)
		return appName
	}
	logger.Info("Zoho: No application matched from path patterns. Defaulting to 'public'")
	return "public"
}

func (g ZohoApplicationSelector) SelectApplication(flow *proxy.Flow) string {
	logger := flow.Log
	logger.Info("Zoho: Selecting application, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	appName := getAppNameWithPathPatterns(flow)
	logger.Debug("Zoho: Final selected application = %s", appName)
	return appName
}
