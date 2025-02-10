package office365

import (
	"github.com/dlclark/regexp2"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

func isLoginCondition(flow *proxy.Flow) bool {
	if flow.Request.URL.Host == "login.microsoftonline.com" && strings.HasPrefix(flow.Request.URL.Path, "/login.srf") {
		return true
	}
	return false
}

type ApplicationSelector interface {
	SelectApplication(host, path string) string
}

type Office365ApplicationSelector struct {
}

var applicationSelectionDomainBasedKeys = map[string]string{
	"outlook.office.com":            "outlook",
	"teams.microsoft.com":           "teams",
	"project.microsoft.com":         "project",
	"planner.cloud.microsoft":       "planner",
	"learning.cloud.microsoft":      "learning",
	"engage.cloud.microsoft":        "engage",
	"web.yammer.com":                "engage",
	"viva.cloud.microsoft":          "viva",
	"forms.office.com":              "forms",
	"insights.cloud.microsoft":      "insights",
	"loop.cloud.microsoft":          "loop",
	"loop.microsoft.com":            "loop",
	"make.powerapps.com":            "powerapps",
	"make.powerautomate.com":        "powerautomate",
	"make.powerpages.microsoft.com": "powerpages",
	"sway.cloud.microsoft":          "sway",
	"whiteboard.office.com":         "whiteboard",
	"to-do.office.com":              "todo",
}

var applicationSelectionDomainsAndPathBasedKeys = map[*regexp.Regexp]map[*regexp2.Regexp]string{
	regexp.MustCompile(`^outlook\.office\.com$`): {
		regexp2.MustCompile(`^/bookings/(.*)?$`, 0):             "bookings",
		regexp2.MustCompile(`^/calendar/(.*)?$`, 0):             "calendar",
		regexp2.MustCompile(`^/tasks/(.*)?$`, 0):                "todo",
		regexp2.MustCompile(`^/people/(.*)?$`, 0):               "people",
		regexp2.MustCompile(`^/host/(?!.*\/ToDoId).*$`, 0):      "onedrive",
		regexp2.MustCompile(`^/host/(.*/ToDoId)`, 0):            "todo",
		regexp2.MustCompile(`^/groups/(.*)?$`, 0):               "public", // Keeping it public for now
		regexp2.MustCompile(`^(?!/bookings/|/calendar/).*$`, 0): "outlook",
	},
	regexp.MustCompile(`^www\.microsoft365\.com$`): {
		regexp2.MustCompile(`^/launch/Word(.*)?$`, 0):       "word",
		regexp2.MustCompile(`^/launch/Excel(.*)?$`, 0):      "excel",
		regexp2.MustCompile(`^/launch/PowerPoint(.*)?$`, 0): "powerpoint",
		regexp2.MustCompile(`^/launch/OneNote(.*)?$`, 0):    "onenote",
		regexp2.MustCompile(`^/launch/Visio(.*)?$`, 0):      "viso",
		regexp2.MustCompile(`^/launch/Stream(.*)?$`, 0):     "stream",
		regexp2.MustCompile(`^/onedrive/(.*)?$`, 0):         "onedrive",
	},
	regexp.MustCompile(`^m365\.cloud\.microsoft$`): {
		regexp2.MustCompile(`^/launch/Word(.*)?$`, 0):       "word",
		regexp2.MustCompile(`^/launch/Excel(.*)?$`, 0):      "excel",
		regexp2.MustCompile(`^/launch/PowerPoint(.*)?$`, 0): "powerpoint",
		regexp2.MustCompile(`^/launch/OneNote(.*)?$`, 0):    "onenote",
		regexp2.MustCompile(`^/launch/Visio(.*)?$`, 0):      "viso",
		regexp2.MustCompile(`^/launch/Stream(.*)?$`, 0):     "stream",
		regexp2.MustCompile(`^/onedrive/(.*)?$`, 0):         "onedrive",
	},
	regexp.MustCompile(`substrate\.office\.com$`): {
		regexp2.MustCompile(`.*/api/.*&apps=Excel.*`, 0): "excel",
	},
	regexp.MustCompile(`.*-my\.sharepoint\.com$`): {
		regexp2.MustCompile(`^/:w:/r/(.*)?$`, 0):                                             "word",
		regexp2.MustCompile(`^/:x:/r/(.*)?$`, 0):                                             "excel",
		regexp2.MustCompile(`^/:p:/r/(.*)?$`, 0):                                             "powerpoint",
		regexp2.MustCompile(`^/personal/$`, 0):                                               "powerpoint",
		regexp2.MustCompile(`^/personal/.*/_api/.*$`, 0):                                     "powerpoint",
		regexp2.MustCompile(`^/:o:/r/$`, 0):                                                  "onenote",
		regexp2.MustCompile(`^/:u:/r/$`, 0):                                                  "viso",
		regexp2.MustCompile(`(.*/lists.aspx)|(.*/Lists/.*)`, 0):                              "lists",
		regexp2.MustCompile(`(.*/stream.aspx)|(.*/Lists/.*)`, 0):                             "lists",
		regexp2.MustCompile(`^(?!/:w:/r/|/:x:/r/|/:p:/r/|/:o:/r/|/:u:/r/|/personal/).*$`, 0): "onedrive",
	},
	regexp.MustCompile(`.*\.sharepoint\.com`): {
		regexp2.MustCompile(`^/vivahome.aspx$`, 0):  "connections",
		regexp2.MustCompile(`^(?!/vivahome).*$`, 0): "sharepoint",
	},
}

func (g Office365ApplicationSelector) SelectApplication(host, path string) string {
	if val, ok := applicationSelectionDomainBasedKeys[host]; ok {
		return val
	}

	for domainRegex, pathMap := range applicationSelectionDomainsAndPathBasedKeys {
		// Check if the host matches the domain regex
		if domainRegex.MatchString(host) {
			for pathRegex, app := range pathMap {
				// Check if the path matches the path regex
				if data, _ := pathRegex.MatchString(path); data {
					return app
				}
			}
		}
	}

	return "public"
}
