package preventAccessFiles

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serviceModels"
	"mitmproxy-go/utility"
	"regexp"
	"strings"
	"mitmproxy-go/loggerComponents/logger"
)

var casbApplicationExportData = map[string]func(*proxy.Request) bool{
	"atlassian": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Atlassian export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		if (strings.Contains(request.URL.Host, "api.media.atlassian.com") && strings.Contains(request.URL.String(), "/binary") && !strings.Contains(request.URL.String(), "/artifact") && request.URL.Query().Get("dl") == "true") || ((strings.HasPrefix(request.URL.Path, "/si/jira.issueviews:") || (strings.HasPrefix(request.URL.Path, "/sr/jira.issueviews:"))) && strings.Contains(request.URL.Host, ".atlassian.net")) {
			logger.Debug("Atlassian export restriction matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
			return false
		}
		logger.Debug("Atlassian export restriction not matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
	"google": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Google export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		if strings.Contains(request.URL.String(), "/sharing/boq/driveshare") || strings.Contains(request.URL.String(), "/export?format") || strings.Contains(request.URL.String(), "exports?key") || strings.Contains(request.URL.RawQuery, "&export=native_doc_export") || strings.Contains(request.URL.RawQuery, "&export=download") || (strings.Contains(request.URL.Host, "mail-attachment.googleusercontent.com") || (strings.Contains(request.URL.Host, "mail-attachment.google.com") && strings.Contains(request.URL.String(), "/attachment/u/0/"))) || (request.URL.Host == "drive.usercontent.google.com" && strings.Contains(request.URL.Path, "/download")) || strings.Contains(request.URL.Path, "drivesharing") || strings.Contains(request.URL.Path, "publishsettings") || strings.Contains(request.URL.Path, "publishingsettings") || strings.Contains(request.URL.String(), "startexport") || strings.Contains(request.URL.Path, "/download") || strings.Contains(request.URL.Path, "/exports") || strings.Contains(request.URL.Path, "/export") {
			logger.Debug("Google export restriction matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
			return false
		}
		logger.Debug("Google export restriction not matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
	"office365": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Office365 export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		if strings.Contains(request.URL.Path, "transform/zip") || ((strings.Contains(request.URL.Host, "officeapps.live.com") || strings.Contains(request.URL.Host, ".sharepoint.com")) && (strings.Contains(request.URL.String(), "type=downloadpdfwithoutcomments") || strings.Contains(request.URL.String(), "type=downloadpdf") || strings.Contains(request.URL.String(), "download.aspx") ||
			strings.Contains(request.URL.String(), "XlFileHandler.aspx")) || strings.Contains(request.URL.Path, "EwaInternalWebService.json/GetPrintSettings") || strings.Contains(request.URL.Path, "printhandler.ashx") || strings.Contains(request.URL.String(), "action=DownloadCopy") ||
			strings.Contains(request.URL.String(), "pods/odpHandler.ashx") || strings.Contains(request.URL.String(), "pods/downloadAsImagesHandler.ashx") || strings.Contains(request.URL.String(), "WordViewer/request.odt?WOPIsrc") || strings.Contains(request.URL.Path, "request.pdf")) || (regexp.MustCompile("https://inc-visio.officeapps.live.com/v/get$").MatchString(request.URL.String())) || (regexp.MustCompile("https://.*-mediap.svc.ms/transform/zip$").MatchString(request.URL.String())) {
			logger.Debug("Office365 export restriction matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
			return false
		}
		logger.Debug("Office365 export restriction not matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
	"asana": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Asana export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		if strings.Contains(request.URL.Path, "get_asset") && strings.Contains(request.URL.RawQuery, "asset_id") && strings.Contains(request.URL.RawQuery, "force_download") {
			logger.Debug("Asana export restriction matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
			return false
		}
		logger.Debug("Asana export restriction not matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
	"figma": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Figma export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
	"dropbox": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Dropbox export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		if strings.Contains(request.URL.RawQuery, "_download_id") || strings.Contains(request.URL.Path, "download") || strings.Contains(request.URL.Path, "get_temporary_video_download_link") || strings.Contains(request.URL.Path, "download") || strings.Contains(request.URL.Path, "download_zip") || strings.Contains(request.URL.Path, "export") {
			logger.Debug("Dropbox export restriction matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
			return false
		}
		logger.Debug("Dropbox export restriction not matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
	"zoho": func(request *proxy.Request) bool {
		logger.Debug("Evaluating Zoho export restriction - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		if strings.Contains(request.URL.Host, "download-accl") || strings.Contains(request.URL.String(), "download") || strings.Contains(request.URL.Path, "Download") || strings.Contains(request.URL.Path, "downloadauth") || strings.Contains(request.URL.Path, "multizip") || strings.Contains(request.URL.String(), "export") || strings.Contains(request.URL.String(), "downloadpdf=true") || strings.Contains(request.URL.String(), "/print") || strings.Contains(request.URL.Path, "msgDownload") || strings.Contains(request.URL.Path, "WEB_EXPORT_APPOINTMENT") || strings.Contains(request.URL.Path, "ExportAction") || strings.Contains(request.URL.Path, "CustomReportExport") || strings.Contains(request.URL.Path, "PrintPreviewListView") || strings.Contains(request.URL.Path, "fileExport") {
			logger.Debug("Zoho export restriction matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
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
					logger.Debug("Zoho export restriction not matched - Payload: %s", string(payload))
					return true
				}
				if strings.Contains(string(payload), contentChecks) {
					logger.Debug("Zoho export restriction matched - Path: %s, Content: %s", path, contentChecks)
					return false
				}
			}
		}
		logger.Debug("Zoho export restriction not matched - URL: %s, Host: %s", request.URL.String(), request.URL.Host)
		return true
	},
}

func PreventExportAndDownload(flow *proxy.Flow, networkCycle string, casbApp string, uuid string, rcuid string) bool {
	logger.SetRequestID(uuid)
	logger.Info("Preventing export and download")
	logger.Debug("Preventing export and download - NetworkCycle: %s, CasbApp: %s", networkCycle, casbApp)
	if networkCycle == "request" {
		if access, ok := casbApplicationExportData[casbApp]; ok {
			// Call the function if the key exists
			logger.Debug("Calling export restriction function for request cycle - CasbApp: %s", casbApp)
			return access(flow.Request)
		} else {
			logger.Debug("No export restriction function found for request cycle - CasbApp: %s", casbApp)
			return true
		}

	} else {
		logger.Debug("Calling export restriction function for response cycle - CasbApp: %s", casbApp)
		if substituteResp, ok := appExportRestrictionViaResponse[casbApp]; ok {
			logger.Debug("Calling export restriction function for response cycle - CasbApp: %s", casbApp)
			return substituteResp(flow, uuid, rcuid)
		} else if access, ok := casbApplicationExportData[casbApp]; ok {
			logger.Debug("Calling export restriction function for response cycle - CasbApp: %s", casbApp)
			return access(flow.Request)
		} else {
			if flow.Response.Header.Get("Content-Disposition") != "" {
				logger.Debug("Content-Disposition header found in response - Content-Disposition: %s", flow.Response.Header.Get("Content-Disposition"))
				return false
			} else if flow.Response.Header.Get("Content-Type") == "application/octet-stream" || flow.Response.Header.Get("Content-Type") == "application/gzip" || flow.Response.Header.Get("Content-Type") == "application/zip" || flow.Response.Header.Get("Content-Type") == "application/x-tar" || flow.Response.Header.Get("Content-Type") == "application/pdf" || flow.Response.Header.Get("Content-Type") == "application/msword" || flow.Response.Header.Get("Content-Type") == "application/vnd.ms-excel" || flow.Response.Header.Get("Content-Type") == "application/vnd.ms-powerpoint" {
				logger.Debug("Response Headers - %+v", flow.Response.Header)
				return false
			}
		}
	}
	logger.Debug("Export and download not prevented - NetworkCycle: %s, CasbApp: %s", networkCycle, casbApp)

	return true
}

var appExportRestrictionViaResponse = map[string]func(*proxy.Flow, string, string) bool{
	"zoho": func(flow *proxy.Flow, uuid, rcuid string) bool {
		logger.Debug("Evaluating Zoho export restriction - URL: %s, Host: %s", flow.Request.URL.String(), flow.Request.URL.Host)
		if strings.Contains(flow.Request.URL.String(), "show.zoho.in/show/open/") {
			logger.Debug("Zoho export restriction matched - URL: %s, Host: %s", flow.Request.URL.String(), flow.Request.URL.Host)
			replacementBodyByteArr := `5W0WZyRnoSvsuGssLvK5zstZj3vgSqk6piORmXKuTRRzBB6zsKHfYAppAz+gBrk5`
			headerInfo := serviceModels.NewHeaderInfo(flow)
			logger.Debug("Decoding response body - HeaderInfo: %+v", headerInfo)
			bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
			if err != nil {
				logger.Error("Error decoding response body - Error: %s", err)
				return true
			}
			findBytes := `MaMJ1GhpPwfyTjxpscB6tIBL02xKWhDWXPQVUSJFzypTZuQzTTRE23MT+k2GRm1n`
			if findBytes != "" {
				logger.Debug("Replacing find bytes - FindBytes: %s, ReplacementBodyByteArr: %s", findBytes, replacementBodyByteArr)
				bodyBytes = []byte(strings.ReplaceAll(string(bodyBytes), findBytes, replacementBodyByteArr))
			}
			logger.Debug("Re-encoding response body - BodyBytes: %s", string(bodyBytes))
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Debug("Updating content length - ContentLength: %d", headerInfo.ContentLength)
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Debug("Export and download prevented for Zoho")
			return true
		}
		logger.Debug("Zoho export restriction not matched - URL: %s, Host: %s", flow.Request.URL.String(), flow.Request.URL.Host)
		if strings.Contains(flow.Request.URL.Path, "zs_client_pdf") {
			logger.Debug("Evaluating Zoho export restriction - URL: %s, Host: %s", flow.Request.URL.String(), flow.Request.URL.Host)
			headerInfo := serviceModels.NewHeaderInfo(flow)
			logger.Debug("Decoding response body - HeaderInfo: %+v", headerInfo)
			bodyBytes, err := utility.DecodeResponseBody(flow, headerInfo, uuid, rcuid)
			if err != nil {
				logger.Error("Error decoding response body - Error: %s", err)
				return true
			}
			logger.Debug("Decoded response body - BodyBytes Contains: %t", string(bodyBytes) != "")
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
				logger.Debug("Replacing pdf content - PdfContent: %s, PdfContentReplacement: %s", pdfContent, pdfContentReplacement)
				bodyBytes = []byte(strings.ReplaceAll(string(bodyBytes), pdfContent, pdfContentReplacement))
			}
			logger.Debug("Re-encoding response body - BodyBytes Contains: %t", string(bodyBytes) != "")
			imagesRegex := regexp.MustCompile(`convertSvgToCanvas\s*:\s*function\s*\([\s\S]*?\)\s*\{[\s\S]*?SVGToCanvas\.toDATAURL\.createSVGDataUrl\([^\)]*\)\}`)
			imageContent := imagesRegex.FindString(string(bodyBytes))

			logger.Debug("Replacing image content - ImageContent: %s", imageContent)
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
				logger.Debug("Replacing image content - ImageContent: %s, ImageReplacementContent: %s", imageContent, imageReplacementContent)
				bodyBytes = []byte(strings.ReplaceAll(string(bodyBytes), imageContent, imageReplacementContent))
			}
			logger.Debug("Re-encoding response body - BodyBytes Contains: %t", string(bodyBytes) != "")
			utility.ReEncodeResponseBody(flow, bodyBytes, headerInfo, uuid, rcuid)
			logger.Debug("Updating content length - ContentLength: %d", headerInfo.ContentLength)	
			utility.UpdateContentLength(flow, headerInfo.ContentLength, uuid, rcuid)
			logger.Debug("Export and download prevented for Zoho")
			return true
		}
		logger.Debug("Zoho export restriction not matched - URL: %s, Host: %s", flow.Request.URL.String(), flow.Request.URL.Host)
		return true
	},

	"google": func(flow *proxy.Flow, uuid, rcuid string) bool {
		logger.Debug("Evaluating Google export restriction - URL: %s, Host: %s", flow.Request.URL.String(), flow.Request.URL.Host)
		if strings.Contains(flow.Request.URL.Host, "sheets.googleusercontent.com") && strings.Contains(flow.Response.Header.Get("Content-Disposition"), "attachment") {
			logger.Debug("Google export restriction matched - URL: %s, Host: %s, Response Header: %+v", flow.Request.URL.String(), flow.Request.URL.Host, flow.Response.Header)
			return false
		}
		logger.Debug("Google export restriction not matched - URL: %s, Host: %s, Response Header: %+v", flow.Request.URL.String(), flow.Request.URL.Host, flow.Response.Header)
		return true
	},
}

func preventShareAccessFiles() {

}

func preventDownloadAccessFiles() {

}
