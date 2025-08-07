package office365CustomFeature

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
	"net/http"
	"regexp"
	"strings"
)

func OnedriveFileCopyRestriction(flow *proxy.Flow) bool {
	logger.Info("Evaluating Onedrive file copy restriction")
	logger.Debug("Evaluating Onedrive file copy restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.Path, "CreateCopyJobs") {
		logger.Debug("Onedrive file copy restriction matched - RequestURL: %s", flow.Request.URL.String())
		return false
	}
	logger.Info("Onedrive file copy restriction not matched")
	logger.Debug("Onedrive file copy restriction not matched - RequestURL: %s", flow.Request.URL.String())
	return true
}

func OnedriveFileDeleteRestriction(flow *proxy.Flow) bool {
	logger.Info("Evaluating Onedrive file delete restriction")
	logger.Debug("Evaluating Onedrive file delete restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.Path, "me/drive/items") || (regexp.MustCompile(`_api\/[^\/]+\/drives\/[^\/]+\/items`).MatchString(flow.Request.URL.Path) && flow.Request.Method == http.MethodDelete) || strings.Contains(flow.Request.URL.Path, "_api/$batch") {
		logger.Debug("Onedrive file delete restriction matched - RequestURL: %s", flow.Request.URL.String())
		return false
	}
	logger.Info("Onedrive file delete restriction not matched")
	logger.Debug("Onedrive file delete restriction not matched - RequestURL: %s", flow.Request.URL.String())
	return true
}

func SharepointAppsFileCopyRestriction(flow *proxy.Flow) bool {
	logger.Info("Evaluating Sharepoint apps file copy restriction")
	logger.Debug("Evaluating Sharepoint apps file copy restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.HasSuffix(flow.Request.URL.Path, "/hostuploadhandler.ashx") || (strings.HasSuffix(flow.Request.URL.Path, "/sharepointsaveashandler.ashx") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler") || strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler")) {
		logger.Debug("Sharepoint apps file copy restriction matched - RequestURL: %s", flow.Request.URL.String())
		return false
	}
	logger.Info("Sharepoint apps file copy restriction not matched")
	logger.Debug("Sharepoint apps file copy restriction not matched - RequestURL: %s", flow.Request.URL.String())
	return true
}

func SharepointAppsFileDeleteRestriction(flow *proxy.Flow) bool {
	logger.Info("Evaluating Sharepoint apps file delete restriction")
	logger.Debug("Evaluating Sharepoint apps file delete restriction - RequestBody: %s", string(flow.Request.Body))
	if strings.Contains(string(flow.Request.Body), "recycle") {
		logger.Debug("Sharepoint apps file delete restriction matched - RequestBody: %s", string(flow.Request.Body))
		return false
	}
	logger.Info("Sharepoint apps file delete restriction not matched")
	logger.Debug("Sharepoint apps file delete restriction not matched - RequestBody: %s", string(flow.Request.Body))
	return true
}
