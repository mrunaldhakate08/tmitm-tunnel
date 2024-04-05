package google

import "mitmproxy-go/utility"

var applicationKeys = map[string]string{
	"mail.google.com":                       "mail",
	"chat.google.com":                       "chat",
	"meet.google.com":                       "meet",
	"docs.google.com":                       "docs",
	"drive.google.com":                      "drive",
	"calendar.google.com":                   "calendar",
	"currents.google.com":                   "currents",
	"ads.google.com":                        "gads",
	"cloud.google.com":                      "gcloud",
	"search.google.com":                     "gsearch",
	"groups.google.com":                     "groups",
	"keep.google.com":                       "keep",
	"maps.google.com":                       "maps",
	"news.google.com":                       "news",
	"photos.google.com":                     "photos",
	"sites.google.com":                      "sites",
	"tasks.google.com":                      "tasks",
	"www.google.com":                        "youtube",
	"mail-attachment.googleusercontent.com": "mail",
	"mail-attachment.google.com":            "mail",
	"drive.usercontent.google.com":          "docs",
}

func applicationSelector(host string) string {
	if val, ok := applicationKeys[host]; ok {
		return val
	}
	return "public"
}

func isLoginAcsReq(reqBody string) string {
	acsUrl, check := utility.GetQueryParam(reqBody, "au")
	if !check {
		return ""
	}
	return acsUrl
}
