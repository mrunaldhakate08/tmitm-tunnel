package dropbox

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"net/url"
	"strings"
)

var (
	filePath    = utility.GetWorkingDirectory() + "/applications/dropbox"
	packageName = "dropbox"
	casbAppName = "dropbox"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

type DropboxApplicationSelector struct{}

func loginCondition(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.String(), "/saml_login") {
		return true
	}
	return false
}

var applicationKeys = map[string]string{
	"www.dropbox.com":    "dropbox",
	"dash.dropbox.com":   "dash",
	"replay.dropbox.com": "replay",
	"signatures":         "signatures",
	"docsend.com":        "docsend",
	"docsend":            "docsend",
	"backup":             "backup",
	"transfer":           "transfer",
	"paper":              "paper",
	"password":           "password",
}

func getAppNameWithDomain(host string) string {
	if val, ok := applicationKeys[host]; ok {
		return val
	}
	return "public"
}

func getAppNameFromOrigin(flow *proxy.Flow) string {
	origin := flow.Request.Header.Get("Origin")
	parsedURL, err := url.Parse(origin)
	if err != nil {
		return "public"
	}
	host := parsedURL.Hostname()

	appname := getAppNameWithDomain(host)
	if appname != "public" {
		return appname
	}
	return "public"
}

func getAppNameWithPathPatterns(flow *proxy.Flow) string {
	urlSegments := strings.Split(strings.Trim(flow.Request.URL.Path, "/"), "/")
	if len(urlSegments) > 0 {
		if val, ok := applicationKeys[urlSegments[0]]; ok {
			return val
		}
	}
	return ""
}

func (g DropboxApplicationSelector) SelectApplication(flow *proxy.Flow) string {
	if flow.Request.URL.Host == "api.dropboxapi.com" {
		appname := getAppNameFromOrigin(flow)
		if appname != "public" {
			return appname
		}
	}
	appname := getAppNameWithPathPatterns(flow)
	if appname == "" {
		appname = getAppNameWithDomain(flow.Request.URL.Host)
	}
	return appname
}
