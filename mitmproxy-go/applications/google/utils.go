package google

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"regexp"
	"strings"
)

type ApplicationSelector interface {
	SelectApplication(host string) string
}

type GoogleApplicationSelector struct{}

func isLoginCondition(input string) bool {

	regexPattern1 := `^\/samlrp\/[^\/]+\/acs$`
	regexPattern2 := `^\/samlrp\/acs\?rpid=[a-zA-Z0-9]+$`
	match1, err1 := regexp.MatchString(regexPattern1, input)
	if err1 != nil {
		match1 = false
	}
	match2, err2 := regexp.MatchString(regexPattern2, input)
	if err2 != nil {
		match2 = false
	}
	return match1 || match2
}

func loginCondition(flow *proxy.Flow) bool {
	if (flow.Request.URL.Host == "accounts.google.com" &&
		flow.Request.Method == http.MethodPost &&
		strings.Contains(flow.Request.URL.String(), "/samlrp") &&
		strings.Contains(flow.Request.URL.String(), "/acs") &&
		isLoginCondition(flow.Request.URL.Path)) ||
		(flow.Request.URL.Host == "www.google.com" &&
			flow.Request.Method == http.MethodPost &&
			strings.Contains(flow.Request.URL.Path, "/acs") &&
			strings.Contains(flow.Request.URL.Path, "/a/")) {
		return true
	}
	return false
}

var applicationKeys = map[string]string{
	"drive.usercontent.google.com":          "drive",
	"mail-attachment.googleusercontent.com": "mail",
	"mail.google.com":                       "mail",
	"calendar.google.com":                   "calendar",
	"currents.google.com":                   "currents",
	"docs.google.com":                       "docs",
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

func (g GoogleApplicationSelector) SelectApplication(host string) string {
	if val, ok := applicationKeys[host]; ok {
		return val
	}
	return "public"
}
