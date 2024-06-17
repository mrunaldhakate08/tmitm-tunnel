package google

type ApplicationSelector interface {
	SelectApplication(host string) string
}

type GoogleApplicationSelector struct{}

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
