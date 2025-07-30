package dropbox

import (
	"mitmproxy-go/loggerComponents/server_log_recorder"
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
		server_log_recorder.Debug("Login condition met - URL contains /saml_login")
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
		server_log_recorder.Debug("Application found by domain - Host: %s, App: %s", host, val)
		return val
	}
	server_log_recorder.Debug("No application found for domain, using 'public' - Host: %s", host)
	return "public"
}

func getAppNameFromOrigin(flow *proxy.Flow) string {
	origin := flow.Request.Header.Get("Origin")
	parsedURL, err := url.Parse(origin)
	if err != nil {
		server_log_recorder.Debug("Failed to parse Origin header, using 'public' - Origin: %s", origin)
		return "public"
	}
	host := parsedURL.Hostname()

	appname := getAppNameWithDomain(host)
	server_log_recorder.Debug("Application determined from Origin - Origin: %s, Host: %s, App: %s", origin, host, appname)
	return appname
}

func getAppNameWithPathPatterns(flow *proxy.Flow) string {
	urlSegments := strings.Split(strings.Trim(flow.Request.URL.Path, "/"), "/")
	if len(urlSegments) > 0 {
		if val, ok := applicationKeys[urlSegments[0]]; ok {
			server_log_recorder.Debug("Application found by path pattern - First segment: %s, App: %s", urlSegments[0], val)
			return val
		}
	}
	server_log_recorder.Debug("No application found by path pattern - Path: %s", flow.Request.URL.Path)
	return ""
}

func (g DropboxApplicationSelector) SelectApplication(flow *proxy.Flow) string {
	server_log_recorder.Debug("Selecting application for Dropbox - Host: %s, Path: %s", flow.Request.URL.Host, flow.Request.URL.Path)
	
	if flow.Request.URL.Host == "api.dropboxapi.com" {
		appname := getAppNameFromOrigin(flow)
		if appname != "public" {
			server_log_recorder.Debug("Application selected from Origin for API host - App: %s", appname)
			return appname
		}
	}
	
	appname := getAppNameWithPathPatterns(flow)
	if appname == "" {
		appname = getAppNameWithDomain(flow.Request.URL.Host)
		server_log_recorder.Debug("Application selected from domain - App: %s", appname)
	} else {
		server_log_recorder.Debug("Application selected from path pattern - App: %s", appname)
	}
	
	server_log_recorder.Info("Dropbox application selection completed - Selected app: %s", appname)
	return appname
}
