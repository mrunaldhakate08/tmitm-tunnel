package preventAccessFiles

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

var casbApplicationExportData = map[string]func(*proxy.Request) bool{
	"atlassian": func(request *proxy.Request) bool {
		if (strings.Contains(request.URL.Host, "api.media.atlassian.com") && strings.Contains(request.URL.String(), "/binary") && !strings.Contains(request.URL.String(), "/artifact") && request.URL.Query().Get("dl") == "true") || ((strings.HasPrefix(request.URL.Path, "/si/jira.issueviews:") || (strings.HasPrefix(request.URL.Path, "/sr/jira.issueviews:"))) && strings.Contains(request.URL.Host, ".atlassian.net")) {
			return false
		}
		return true
	},
	"google": func(request *proxy.Request) bool {
		if strings.Contains(request.URL.String(), "/sharing/boq/driveshare") || strings.Contains(request.URL.String(), "/export?format") || strings.Contains(request.URL.String(), "&export=download") || (strings.Contains(request.URL.Host, "mail-attachment.googleusercontent.com") || (strings.Contains(request.URL.Host, "mail-attachment.google.com") && strings.Contains(request.URL.String(), "/attachment/u/0/"))) || (request.URL.Host == "drive.usercontent.google.com" && strings.Contains(request.URL.Path, "/download")) || strings.Contains(request.URL.Path, "drivesharing") || strings.Contains(request.URL.Path, "publishsettings") || strings.Contains(request.URL.Path, "publishingsettings") {
			return false
		}
		return true
	},
	"office365": func(request *proxy.Request) bool {
		if strings.Contains(request.URL.Path, "transform/zip") || ((strings.Contains(request.URL.Host, "officeapps.live.com") || strings.Contains(request.URL.Host, ".sharepoint.com")) && (strings.Contains(request.URL.String(), "type=downloadpdfwithoutcomments") || strings.Contains(request.URL.String(), "type=downloadpdf") || strings.Contains(request.URL.String(), "download.aspx") ||
			strings.Contains(request.URL.String(), "XlFileHandler.aspx")) || strings.Contains(request.URL.Path, "EwaInternalWebService.json/GetPrintSettings") || strings.Contains(request.URL.Path, "printhandler.ashx") || strings.Contains(request.URL.String(), "action=DownloadCopy") ||
			strings.Contains(request.URL.String(), "pods/odpHandler.ashx") || strings.Contains(request.URL.String(), "pods/downloadAsImagesHandler.ashx") || strings.Contains(request.URL.String(), "WordViewer/request.odt?WOPIsrc") || strings.Contains(request.URL.Path, "request.pdf")) || (regexp.MustCompile("https://inc-visio.officeapps.live.com/v/get$").MatchString(request.URL.String())) || (regexp.MustCompile("https://.*-mediap.svc.ms/transform/zip$").MatchString(request.URL.String())) {
			return false
		}
		return true
	},
	"asana": func(request *proxy.Request) bool {
		if strings.Contains(request.URL.Path, "get_asset") && strings.Contains(request.URL.RawQuery, "asset_id") && strings.Contains(request.URL.RawQuery, "force_download") {
			return false
		}
		return true
	},
	"figma": func(request *proxy.Request) bool {
		return true
	},
	"dropbox": func(request *proxy.Request) bool {
		if strings.Contains(request.URL.RawQuery, "_download_id") || strings.Contains(request.URL.Path, "download") || strings.Contains(request.URL.Path, "get_temporary_video_download_link") || strings.Contains(request.URL.Path, "download") || strings.Contains(request.URL.Path, "download_zip") || strings.Contains(request.URL.Path, "export") {
			return false
		}
		return true
	},
}

func PreventExportAndDownload(flow *proxy.Flow, networkCycle string, casbApp string, uuid string, rcuid string) bool {
	if networkCycle == "request" {
		if access, ok := casbApplicationExportData[casbApp]; ok {
			// Call the function if the key exists
			return access(flow.Request)
		} else {
			return true
		}

	} else {
		if access, ok := casbApplicationExportData[casbApp]; ok {
			// Call the function if the key exists
			return access(flow.Request)
		} else {
			if flow.Response.Header.Get("Content-Disposition") != "" {
				return false
			} else if flow.Response.Header.Get("Content-Type") == "application/octet-stream" || flow.Response.Header.Get("Content-Type") == "application/gzip" || flow.Response.Header.Get("Content-Type") == "application/zip" || flow.Response.Header.Get("Content-Type") == "application/x-tar" || flow.Response.Header.Get("Content-Type") == "application/pdf" || flow.Response.Header.Get("Content-Type") == "application/msword" || flow.Response.Header.Get("Content-Type") == "application/vnd.ms-excel" || flow.Response.Header.Get("Content-Type") == "application/vnd.ms-powerpoint" {
				return false
			}
		}
	}

	return true
}

func preventShareAccessFiles() {

}

func preventDownloadAccessFiles() {

}
