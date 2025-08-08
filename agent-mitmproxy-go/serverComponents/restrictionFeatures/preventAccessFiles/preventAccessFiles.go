package preventAccessFiles

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"agent-mitmproxy-go/serviceModels"
	"agent-mitmproxy-go/utility"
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
		if strings.Contains(request.URL.String(), "/sharing/boq/driveshare") || strings.Contains(request.URL.String(), "/export?format") || strings.Contains(request.URL.String(), "exports?key") || strings.Contains(request.URL.RawQuery, "&export=native_doc_export") || strings.Contains(request.URL.RawQuery, "&export=download") || (strings.Contains(request.URL.Host, "mail-attachment.googleusercontent.com") || (strings.Contains(request.URL.Host, "mail-attachment.google.com") && strings.Contains(request.URL.String(), "/attachment/u/0/"))) || (request.URL.Host == "drive.usercontent.google.com" && strings.Contains(request.URL.Path, "/download")) || strings.Contains(request.URL.Path, "drivesharing") || strings.Contains(request.URL.Path, "publishsettings") || strings.Contains(request.URL.Path, "publishingsettings") || strings.Contains(request.URL.String(), "startexport") || strings.Contains(request.URL.String(), "pdf?id") || strings.Contains(request.URL.String(), "pptx?id") || strings.Contains(request.URL.String(), "odp?id") || strings.Contains(request.URL.String(), "svg?id") || strings.Contains(request.URL.String(), "jpeg?id") || strings.Contains(request.URL.String(), "txt?id") || strings.Contains(request.URL.String(), "png?id") || (regexp.MustCompile(`takeout-download-drive(?:-[a-z]{2})?\.usercontent\.google\.com`).MatchString(request.URL.String())) || strings.Contains(request.URL.String(), "/download") || strings.Contains(request.URL.String(), "/exports") {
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
	"zoho": func(request *proxy.Request) bool {
		if strings.Contains(request.URL.Host, "download-accl") || strings.Contains(request.URL.String(), "download") || strings.Contains(request.URL.Path, "Download") || strings.Contains(request.URL.Path, "downloadauth") || strings.Contains(request.URL.Path, "multizip") || strings.Contains(request.URL.String(), "export") || strings.Contains(request.URL.String(), "downloadpdf=true") || strings.Contains(request.URL.String(), "/print") || strings.Contains(request.URL.Path, "msgDownload") || strings.Contains(request.URL.Path, "WEB_EXPORT_APPOINTMENT") || strings.Contains(request.URL.Path, "ExportAction") || strings.Contains(request.URL.Path, "CustomReportExport") || strings.Contains(request.URL.Path, "PrintPreviewListView") || strings.Contains(request.URL.Path, "fileExport") {
			return false
		}
		var pathContentMap = map[string]string{
			"sheet/open/":      "printType",
			"batch/activities": "print",
			"show/actionlog":   "PDF_DOWNLOAD_STARTED",
			"mics":             "ZS_WEB_SAVEASIMG",
		}
		for path, contentChecks := range pathContentMap {
			if strings.Contains(request.URL.Path, path) {
				payload := request.Body
				if len(payload) == 0 {
					return true
				}
				if strings.Contains(string(payload), contentChecks) {
					return false
				}
			}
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
		if substituteResp, ok := appExportRestrictionViaResponse[casbApp]; ok {
			return substituteResp(flow, uuid, rcuid)
		} else if access, ok := casbApplicationExportData[casbApp]; ok {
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

var appExportRestrictionViaResponse = map[string]func(*proxy.Flow, string, string) bool{
	"zoho": func(flow *proxy.Flow, uuid, rcuid string) bool {
		if strings.Contains(flow.Request.URL.String(), "show.zoho.in/show/open/") {
			replacementBodyByteArr := `5W0WZyRnoSvsuGssLvK5zstZj3vgSqk6piORmXKuTRRzBB6zsKHfYAppAz+gBrk5`
			headerInfo := serviceModels.NewHeaderInfo(flow)
			bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
			if err != nil {
				return true
			}
			findBytes := `MaMJ1GhpPwfyTjxpscB6tIBL02xKWhDWXPQVUSJFzypTZuQzTTRE23MT+k2GRm1n`
			if findBytes != "" {
				bodyBytes = []byte(strings.ReplaceAll(string(bodyBytes), findBytes, replacementBodyByteArr))
			}
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			return true
		}
		if strings.Contains(flow.Request.URL.Path, "zs_client_pdf") {
			headerInfo := serviceModels.NewHeaderInfo(flow)
			bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
			if err != nil {
				return true
			}
			pdfRegex := regexp.MustCompile(`convertToPdf\s*:\s*function\s*\([\s\S]*?\)\s*\{[\s\S]*?f\.save\(SVGToCanvas\.docData\.getRawDocName\(SVGToCanvas\.docData\.docInfo\)\+\"\.pdf\"\)\}`)
			pdfContent := pdfRegex.FindString(string(bodyBytes))
			pdfContentReplacement := `convertToPdf: function(t,s,c,l,e) {
				var n = c.withPDFInfo
				, r = SVGToCanvas.docData.doc.slideSetup.size.width
				, i = SVGToCanvas.docData.doc.slideSetup.size.height
				, a = "PORTRAIT" == SVGToCanvas.docData.doc.slideSetup.orient ? "p" : "l"
				, u = r
				, h = i
				, f = (window.jsPDF = window.jspdf.jsPDF,
			  new jsPDF(a,"pt",[u, h]))
				, r = f.internal.pageSize.width
				, i = f.internal.pageSize.height;
				f.setFontSize(24);
				f.text("Unauthorized Action", 20, 50);
				f.save("Unauthorized_Action.pdf");
			}`

			if pdfContent != "" {
				bodyBytes = []byte(strings.ReplaceAll(string(bodyBytes), pdfContent, pdfContentReplacement))
			}

			imagesRegex := regexp.MustCompile(`convertSvgToCanvas\s*:\s*function\s*\([\s\S]*?\)\s*\{[\s\S]*?SVGToCanvas\.toDATAURL\.createSVGDataUrl\([^\)]*\)\}`)
			imageContent := imagesRegex.FindString(string(bodyBytes))

			imageReplacementContent := `convertSvgToCanvas: function(t) {
				var e = t.data("targetObj")
					, n = (e.scale,
					SVGToCanvas.SLIDE.resetScaleToOne(t.find("#render_container"), e),
					t.find("span").html())
					, t = (t.remove(),
					n = '<svg xmlns="http://www.w3.org/2000/svg" width="500" height="200">' +
						'<text x="50%" y="50%" font-size="30" text-anchor="middle" fill="red">Unauthorized Action</text>' +
						'</svg>',
					new Blob([n], {
						type: "image/svg+xml"
					}))
					, n = URL.createObjectURL(t);

				SVGToCanvas.toDATAURL.createSVGDataUrl(n, e);
			}`
			if imageContent != "" {
				bodyBytes = []byte(strings.ReplaceAll(string(bodyBytes), imageContent, imageReplacementContent))
			}
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			return true
		}
		return true
	},
}

func preventShareAccessFiles() {

}

func preventDownloadAccessFiles() {

}
