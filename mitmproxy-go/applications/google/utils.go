package google

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
	"regexp"
	"strings"

	"github.com/dlclark/regexp2"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

type GoogleApplicationSelector struct{}

func isLoginCondition(input string) bool {
	logger.Info("Checking login condition regex for Google")
	logger.Debug("Regex Input: %s", input)

	regexPattern1 := `^.*\/samlrp\/[^\/]+\/acs$`
	regexPattern2 := `^.*\/samlrp\/acs\?rpid=[a-zA-Z0-9]+$`

	match1, err1 := regexp.MatchString(regexPattern1, input)
	if err1 != nil {
		logger.Error("Regex match error - Pattern: %s, Input: %s, Error: %v", regexPattern1, input, err1)
		match1 = false
	}
	match2, err2 := regexp.MatchString(regexPattern2, input)
	if err2 != nil {
		logger.Error("Regex match error - Pattern: %s, Input: %s, Error: %v", regexPattern2, input, err2)
		match2 = false
	}
	logger.Debug("Regex match results: match1=%v, match2=%v", match1, match2)
	return match1 || match2
}

func loginCondition(flow *proxy.Flow) bool {
	logger.Info("Evaluating login condition for Google")
	if (strings.Contains(flow.Request.URL.String(), "/samlrp") &&
		strings.Contains(flow.Request.URL.String(), "/acs") &&
		isLoginCondition(flow.Request.URL.String())) ||
		(strings.Contains(flow.Request.URL.Path, "/acs") &&
			strings.Contains(flow.Request.URL.Path, "/a/")) {
		logger.Info("Login condition met for Google")
		logger.Debug("Request URL: %s, Path: %s", flow.Request.URL.String(), flow.Request.URL.Path)
		return true
	}
	logger.Info("Login condition not met for Google")
	logger.Debug("Request URL: %s, Path: %s", flow.Request.URL.String(), flow.Request.URL.Path)
	return false
}

var applicationKeys = map[string]string{
	"drive.usercontent.google.com":          "drive",
	"mail-attachment.googleusercontent.com": "mail",
	"mail.google.com":                       "mail",
	"calendar.google.com":                   "calendar",
	"currents.google.com":                   "currents",
	"drive.google.com":                      "drive",
	"ads.google.com":                        "ads",
	"cloud.google.com":                      "cloud",
	"search.google.com":                     "console",
	"groups.google.com":                     "groups",
	"keep.google.com":                       "keep",
	"maps.google.com":                       "maps",
	"meet.google.com":                       "meet",
	"news.google.com":                       "news",
	"photos.google.com":                     "photos",
	"sites.google.com":                      "sites",
	"tasks.google.com":                      "tasks",
	"www.youtube.com":                       "youtube",
	"chat.google.com":                       "chat",
	"contacts.google.com":                   "contacts",
	"earth.google.com":                      "earth",
	"podcasts.google.com":                   "podcasts",
	"messages.google.com":                   "message",
	"vault.google.com":                      "vault",
	"translate.google.com":                  "translate",
	"jamboard.google.com":                   "jamboard",
	"admanager.google.com":                  "admanager",
	"adsense.google.com":                    "adsense",
	"analytics.google.com":                  "analytics",
	"datastudio.google.com":                 "datastudio",
	"campaignmanager.google.com":            "campaignmanager",
	"cloudsearch.google.com":                "cloudsearch",
	"console.cloud.google.com":              "cloudconsole",
}

var applicationSelectionDomainsAndPathBasedKeys = map[*regexp2.Regexp]map[*regexp2.Regexp]string{
	regexp2.MustCompile(`^docs\.google\.com`, 0): {
		regexp2.MustCompile(`^/document/(.*)?`, 0):     "docs",
		regexp2.MustCompile(`^/spreadsheets/(.*)?`, 0): "sheets",
		regexp2.MustCompile(`^/forms/(.*)?`, 0):        "forms",
		regexp2.MustCompile(`^/videos/(.*)?`, 0):       "vids",
		regexp2.MustCompile(`^/presentation/(.*)?`, 0): "slides",
	},
}

var applicationDomainAndKeys = map[*regexp2.Regexp]string{
	regexp2.MustCompile(`takeout-download-drive(?:-[a-z]{2})?\.usercontent\.google\.com`, 0): "drive",
	regexp2.MustCompile(`^.*.sheets.googleusercontent.com$`, 0):                              "sheets",
}

func (g GoogleApplicationSelector) SelectApplication(flow *proxy.Flow) string {
	logger.Info("Selecting application for Google")
	host := flow.Request.URL.Host
	path := flow.Request.URL.Path + flow.Request.URL.RawQuery
	logger.Debug("Host: %s, Path: %s", host, path)
	if val, ok := applicationKeys[host]; ok {
		logger.Debug("Application matched for host: %s, Application: %s", host, val)
		return val
	}
	for domainRegex, pathMap := range applicationSelectionDomainsAndPathBasedKeys {
		// Check if the host matches the domain regex
		if domain, _ := domainRegex.MatchString(host); domain {
			logger.Debug("Host matched domain regex: %s", domainRegex.String())
			for pathRegex, app := range pathMap {
				// Check if the path matches the path regex
				if data, _ := pathRegex.MatchString(path); data {
					logger.Debug("Path matched path regex: %s -> Application: %s", pathRegex.String(), app)
					return app
				}
			}
		}
	}

	for domainRegex, app := range applicationDomainAndKeys {
		domain, _ := domainRegex.MatchString(host)
		if domain {
			logger.Debug("Host matched domain-only regex: %s -> Application: %s", domainRegex.String(), app)
			return app
		}
	}
	logger.Info("No specific application matched. Defaulting to 'public'")
	return "public"
}

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/google"
	packageName = "google"
	casbAppName = "google"
)
