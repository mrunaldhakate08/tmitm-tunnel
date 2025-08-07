package dropboxCustomFeature

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func DropboxFileCopyRestriction(flow *proxy.Flow) bool {
	logger.Info("Evaluating Dropbox file copy restriction")
	logger.Debug("Evaluating Dropbox file copy restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.Path, "copy_v2") || strings.Contains(flow.Request.URL.Path, "copy_batch_v2") || strings.Contains(flow.Request.URL.Path, "copy_batch/check_v2") || strings.Contains(flow.Request.URL.Path, "copy_reference/get") || strings.Contains(flow.Request.URL.Path, "copy_reference/save") {
		logger.Debug("Dropbox file copy restriction matched - RequestURL: %s", flow.Request.URL.String())
		return false
	}
	logger.Info("Dropbox file copy restriction not matched")
	logger.Debug("Dropbox file copy restriction not matched - RequestURL: %s", flow.Request.URL.String())
	return true
}

func DropboxFileDeleteRestriction(flow *proxy.Flow) bool {
	logger.Info("Evaluating Dropbox file delete restriction")
	logger.Debug("Evaluating Dropbox file delete restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.Path, "delete") || strings.Contains(flow.Request.URL.Path, "delete_batch") || strings.Contains(flow.Request.URL.Path, "delete_all_closed") || strings.Contains(flow.Request.URL.Path, "delete_batch/check") || strings.Contains(flow.Request.URL.Path, "permanently_delete") || strings.Contains(flow.Request.URL.Path, "delete_project") {
		logger.Debug("Dropbox file delete restriction matched - RequestURL: %s", flow.Request.URL.String())
		return false
	}
	logger.Info("Dropbox file delete restriction not matched")
	logger.Debug("Dropbox file delete restriction not matched - RequestURL: %s", flow.Request.URL.String())
	return true
}
