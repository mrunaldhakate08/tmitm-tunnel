package office365

import (
	"regexp"
	"strings"
)

var applicationPaths = map[string]string{
	"teams":                     "teams",
	"sharepoint":                "sharepoint",
	"officeapps":                "sharepoint",
	"outlook":                   "outlook",
	"live":                      "onedrive",
	"mediap":                    "onedrive",
	"graph.microsoft":           "onedrive",
	"login.microsoftonline.com": "public",
	"login.live.com":            "public",
	"aadcdn.msauth.net":         "public",
}

var office365Patterns = map[string]*regexp.Regexp{
	"TeamBaseDomain":              regexp.MustCompile(`^[a-zA-Z0-9-]+\.microsoft\.com$`),
	"SharepointBaseDomain":        regexp.MustCompile(`^[a-zA-Z0-9-]+\.sharepoint\.com$`),
	"OfficeLiveBaseDomain":        regexp.MustCompile(`^[a-zA-Z0-9-]+\.officeapps\.live\.com$`),
	"OutlookLiveBaseDomain":       regexp.MustCompile(`^outlook\.office\.com$`),
	"OneDriveDownloadsBaseDomain": regexp.MustCompile(`^[a-zA-Z0-9-]+\.svc\.ms$`),
	"PublicDomainList":            regexp.MustCompile(`^[a-zA-Z0-9-]+\.microsoftonline\.com$|^[a-zA-Z0-9-]+\.live\.com$|^[a-zA-Z0-9-]+\.msauth\.net$`),
}

func isOffice365Domain(host string) bool {
	for _, pattern := range office365Patterns {
		if pattern.MatchString(host) {
			return true
		}
	}
	return false
}

func pathApplications(path string) string {
	for key, value := range applicationPaths {
		if strings.Contains(path, key) {
			return value
		}
	}

	return ""
}
