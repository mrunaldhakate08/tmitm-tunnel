package office365

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"strings"

	"github.com/dlclark/regexp2"
)

func isLoginCondition(flow *proxy.Flow) bool {
	logger := flow.Log
	logger.Info("Checking if the request is a login condition for office365, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	logger.Debug("Login check - URL: %s, Host: %s, Path: %s", flow.Request.URL.String(), flow.Request.URL.Host, flow.Request.URL.Path)

	if flow.Request.URL.Host == "login.microsoftonline.com" && strings.HasPrefix(flow.Request.URL.Path, "/login.srf") {
		logger.Info("Login condition met for Office365, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
		return true
	}
	logger.Info("Login condition not met for Office365, URL: %s, IP: %s", flow.Request.URL.String(), flow.Request.Header.Get("X-Forwarded-For"))
	return false
}

type ApplicationSelector interface {
	SelectApplication(host, path string) string
}

type Office365ApplicationSelector struct {
}

var applicationSelectionDomainBasedKeys = map[string]string{
	"teams.microsoft.com":                      "teams",
	"project.microsoft.com":                    "project",
	"planner.cloud.microsoft":                  "planner",
	"learning.cloud.microsoft":                 "learning",
	"engage.cloud.microsoft":                   "engage",
	"web.yammer.com":                           "engage",
	"viva.cloud.microsoft":                     "viva",
	"forms.office.com":                         "forms",
	"insights.cloud.microsoft":                 "insights",
	"loop.cloud.microsoft":                     "loop",
	"loop.microsoft.com":                       "loop",
	"make.powerapps.com":                       "powerapps",
	"make.powerautomate.com":                   "powerautomate",
	"make.powerpages.microsoft.com":            "powerpages",
	"sway.cloud.microsoft":                     "sway",
	"whiteboard.office.com":                    "whiteboard",
	"app.whiteboard.microsoft.com":             "whiteboard",
	"whiteboard.cloud.microsoft":               "whiteboard",
	"to-do.office.com":                         "todo",
	"inc-excel.officeapps.live.com":            "excel",
	"excel-telemetry.officeapps.live.com":      "excel",
	"inc-powerpoint.officeapps.live.com":       "powerpoint",
	"powerpoint-telemetry.officeapps.live.com": "powerpoint",
	"inc-onenote.officeapps.live.com":          "onenote",
	"onenote-telemetry.officeapps.live.com":    "onenote", // Adding this check for reference; found this endpoint once using application unable to replicate
	"inc-word-edit.officeapps.live.com":        "word",
	"word-telemetry.officeapps.live.com":       "word",
	"inc-visio.officeapps.live.com":            "visio",
	"inc-visio-telemetry.officeapps.live.com":  "visio",
	"attachments.office.net":                   "outlook",
	"outlook.cloud.microsoft":                  "outlook",
	"outlook.office365.com":                    "outlook",
	"word.cloud.microsoft":                     "word",
	"excel.cloud.microsoft":                    "excel",
	"powerpoint.cloud.microsoft":               "powerpoint",
	"onenote.cloud.microsoft":                  "onenote",
	"teams.cloud.microsoft":                    "teams",
	"outlook.live.com": 						"outlook",
}

var applicationSelectionDomainsAndPathBasedKeys = map[*regexp2.Regexp]map[*regexp2.Regexp]string{
	regexp2.MustCompile(`^outlook\.office\.com`, 0): {
		regexp2.MustCompile(`^/bookings/(.*)?`, 0):        "bookings",
		regexp2.MustCompile(`^/calendar/(.*)?`, 0):        "calendar",
		regexp2.MustCompile(`^/tasks/(.*)?`, 0):           "todo",
		regexp2.MustCompile(`^/people/(.*)?`, 0):          "people",
		regexp2.MustCompile(`^.*&app=People(.*)?`, 0):     "people",
		regexp2.MustCompile(`^/host/(?!.*\/ToDoId).*`, 0): "onedrive",
		regexp2.MustCompile(`^/host/(.*/ToDoId)`, 0):      "todo",
		regexp2.MustCompile(`^/groups/(.*)?`, 0):          "public", // Keeping it public for now
		regexp2.MustCompile(`^(?!/bookings/|/calendar/|/tasks/(.*)?|/people/(.*)?|/host/(?!.*\/ToDoId)|/host/(.*/ToDoId)|/groups/(.*)?|.*&app=People(.*)?).*`, 0): "outlook",
	},
	regexp2.MustCompile(`^www\.microsoft365\.com`, 0): {
		regexp2.MustCompile(`^/launch/Word(.*)?`, 0):       "word",
		regexp2.MustCompile(`^/launch/Excel(.*)?`, 0):      "excel",
		regexp2.MustCompile(`^/launch/PowerPoint(.*)?`, 0): "powerpoint",
		regexp2.MustCompile(`^/launch/OneNote(.*)?`, 0):    "onenote",
		regexp2.MustCompile(`^/launch/Visio(.*)?`, 0):      "visio",
		regexp2.MustCompile(`^/launch/Stream(.*)?`, 0):     "stream",
		regexp2.MustCompile(`^/onedrive/(.*)?`, 0):         "onedrive",
	},
	regexp2.MustCompile(`^m365\.cloud\.microsoft`, 0): {
		regexp2.MustCompile(`^/launch/Word(.*)?`, 0):       "word",
		regexp2.MustCompile(`^/launch/Excel(.*)?`, 0):      "excel",
		regexp2.MustCompile(`^/launch/PowerPoint(.*)?`, 0): "powerpoint",
		regexp2.MustCompile(`^/launch/OneNote(.*)?`, 0):    "onenote",
		regexp2.MustCompile(`^/launch/Visio(.*)?`, 0):      "visio",
		regexp2.MustCompile(`^/launch/Stream(.*)?`, 0):     "stream",
		regexp2.MustCompile(`^/onedrive(/.*)?(\?.*)?`, 0):  "onedrive",
	},
	regexp2.MustCompile(`substrate\.office\.com`, 0): {
		regexp2.MustCompile(`.*/api/.*&apps=Excel.*`, 0): "excel",
	},
	regexp2.MustCompile(`.*-my\.sharepoint\.com`, 0): {
		regexp2.MustCompile(`^/:w:/r/(.*)?`, 0):                                                "word",
		regexp2.MustCompile(`^/:x:/r/(.*)?`, 0):                                                "excel",
		regexp2.MustCompile(`^/:p:/r/(.*)?`, 0):                                                "powerpoint",
		regexp2.MustCompile(`^/personal/(.*?!/download.aspx|.xlsx&|.docx&|.vsdx&).pptx&.*`, 0): "powerpoint",
		regexp2.MustCompile(`^/personal/(.*?!/download.aspx|.xlsx&|.docx&|.pptx&).vsdx&.*`, 0): "visio",
		regexp2.MustCompile(`^/personal/(.*?!/download.aspx|.xlsx&|.vsdx&|.pptx&).docx&.*`, 0): "word",
		regexp2.MustCompile(`^/personal/(.*?!/download.aspx|.docx&|.vsdx&|.pptx&).xlsx.*`, 0):  "word",
		regexp2.MustCompile(`^/personal/.*/_api(?:/site/CreateCopyJobs|/\$batch)`, 0):			"onedrive",
		regexp2.MustCompile(`^\/personal\/+.*\/download.aspx`, 0):								"word",
		regexp2.MustCompile(`^/personal/.*/_api/(?!sp\.RecentFileCollection\.DeltaSync|SP\.List\.GetListDataAsStream|contextinfo|/site/CreateCopyJobs|\$batch).*`, 0):	"powerpoint",
		regexp2.MustCompile(`^/:o:/r/`, 0):                                                     "onenote",
		regexp2.MustCompile(`^/:u:/r/`, 0):                                                     "visio",
		regexp2.MustCompile(`(.*/lists.aspx)|(.*/Lists/.*)|(.*/Lists.aspx?)`, 0):               "lists",
		regexp2.MustCompile(`.*/stream.aspx.*`, 0):                                             "stream",
		regexp2.MustCompile(`^/_forms/default\.aspx.*`, 0):                                     "public", //endpoint for authentication or redirection
		regexp2.MustCompile(`^(?!/:w:/r/|/:x:/r/|/:p:/r/|/:o:/r/|/:u:/r/|^/personal/(?!.*/download.aspx$).*$|^\/personal\/+.*\/download.aspx$).*`, 0): "onedrive",
		regexp2.MustCompile(`^\/personal\/+.*\/onedrive.aspx`, 0):                              "onedrive",
	},
	regexp2.MustCompile(`^(?!.*-my\.sharepoint\.com$).*\.sharepoint\.com`, 0): {
		regexp2.MustCompile(`(.*/vivahome.aspx|.*vivahomefeed.aspx)`, 0): "connections",
		regexp2.MustCompile(`^(?!/vivahome).*`, 0):                       "sharepoint",
	},
	regexp2.MustCompile(`.*-mediap\.svc\.ms`, 0): {
		regexp2.MustCompile(`/transform/zip`, 0): "onedrive",
	},
	regexp2.MustCompile(`^graph\.microsoft\.com`, 0): {
		regexp2.MustCompile(`/me/drive/items/`, 0): "onedrive",
	},
}

func (g Office365ApplicationSelector) SelectApplication(host, path string, logger *logger.Logger) string {
	logger.Info("Selecting application for office365")
	logger.Debug("Application selection details - Host: %s, Path: %s", host, path)

	if val, ok := applicationSelectionDomainBasedKeys[host]; ok {
		logger.Info("Application determined from exact domain match for Office365 - Application: %s", val)
		return val
	}

	for domainRegex, pathMap := range applicationSelectionDomainsAndPathBasedKeys {
		logger.Debug("Checking if the host matches the domain regex for office365 - Host: %s, DomainRegex: %s", host, domainRegex.String())
		if domain, _ := domainRegex.MatchString(host); domain {
			logger.Debug("Host matches the domain regex for office365 - Host: %s, DomainRegex: %s", host, domainRegex.String())
			for pathRegex, app := range pathMap {
				logger.Debug("Checking if the path matches the path regex for office365 - Path: %s, PathRegex: %s", path, pathRegex.String())
				if data, _ := pathRegex.MatchString(path); data {
					logger.Info("Application determined from path match for Office365 - Application: %s", app)
					return app
				}
			}
		}
	}

	logger.Info("No application selected for office365 - Returning public")
	return "public"
}
