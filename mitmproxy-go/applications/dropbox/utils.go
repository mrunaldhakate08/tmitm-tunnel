package dropbox

import (
	"mitmproxy-go/loggerComponents/logger"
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
	logger.Info("Checking login condition")
	logger.Debug("Checking login condition - URL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.String(), "/saml_login") {
		logger.Debug("Login condition met - URL contains /saml_login")
		return true
	}
	logger.Debug("Login condition not met - URL does not contain /saml_login")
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
	logger.Info("Looking up application by domain")
	logger.Debug("Looking up application by domain - Host: %s", host)
	if val, ok := applicationKeys[host]; ok {
		logger.Debug("Application found by domain - Host: %s, App: %s", host, val)
		return val
	}
	logger.Debug("No application found for domain, using 'public' - Host: %s", host)
	return "public"
}

func getAppNameFromOrigin(flow *proxy.Flow) string {
	logger.Info("Extracting application from Origin header")
	origin := flow.Request.Header.Get("Origin")
	logger.Debug("Extracting application from Origin header - Origin: %s", origin)

	parsedURL, err := url.Parse(origin)
	if err != nil {
		logger.Error("Failed to parse Origin header - Origin: %s, Error: %v", origin, err)
		return "public"
	}
	host := parsedURL.Hostname()
	logger.Debug("Parsed hostname from Origin - Hostname: %s", host)

	appname := getAppNameWithDomain(host)
	logger.Debug("Application determined from Origin - Origin: %s, Host: %s, App: %s", origin, host, appname)
	logger.Info("Application name determined from Origin")
	return appname
}

func getAppNameWithPathPatterns(flow *proxy.Flow) string {
	logger.Info("Extracting application from path patterns")
	urlSegments := strings.Split(strings.Trim(flow.Request.URL.Path, "/"), "/")
	if len(urlSegments) > 0 {
		if val, ok := applicationKeys[urlSegments[0]]; ok {
			logger.Debug("Application found by path pattern - First segment: %s, App: %s", urlSegments[0], val)
			return val
		}
	}
	logger.Debug("No application found by path pattern - Path: %s", flow.Request.URL.Path)
	logger.Info("No application found by path pattern, returning empty string")
	return ""
}

func (g DropboxApplicationSelector) SelectApplication(flow *proxy.Flow) string {
	logger.Info("Selecting application for Dropbox")
	logger.Debug("Selecting application for Dropbox - Host: %s, Path: %s", flow.Request.URL.Host, flow.Request.URL.Path)

	if flow.Request.URL.Host == "api.dropboxapi.com" {
		appname := getAppNameFromOrigin(flow)
		if appname != "public" {
			logger.Debug("Application selected from Origin for API host - App: %s", appname)
			return appname
		}
		logger.Debug("No specific application found in Origin for API host, falling back to path patterns")
	}

	logger.Info("Extracting application from path patterns")
	appname := getAppNameWithPathPatterns(flow)
	if appname == "" {
		logger.Debug("No application found by path patterns, falling back to domain lookup")
		logger.Info("Extracting application from domain")
		appname = getAppNameWithDomain(flow.Request.URL.Host)
		logger.Debug("Application selected from domain - App: %s", appname)
	}

	logger.Info("Dropbox application selection completed")
	logger.Debug("Selected app for dropbox: %s", appname)
	return appname
}
