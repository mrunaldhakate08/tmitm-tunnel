package dropboxCustomFeature

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"strings"
)

func DropboxFileCopyRestriction(flow *proxy.Flow) bool {
	logger := flow.Log
	logger.Info("Evaluating Dropbox file copy restriction, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Evaluating Dropbox file copy restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.Path, "copy_v2") || strings.Contains(flow.Request.URL.Path, "copy_batch_v2") || strings.Contains(flow.Request.URL.Path, "copy_batch/check_v2") || strings.Contains(flow.Request.URL.Path, "copy_reference/get") || strings.Contains(flow.Request.URL.Path, "copy_reference/save") {
		logger.Debug("Dropbox file copy restriction matched")
		return false
	}
	logger.Info("Dropbox file copy restriction not matched, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return true
}

func DropboxFileDeleteRestriction(flow *proxy.Flow) bool {
	logger := flow.Log
	logger.Info("Evaluating Dropbox file delete restriction, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Evaluating Dropbox file delete restriction - RequestURL: %s", flow.Request.URL.String())
	if strings.Contains(flow.Request.URL.Path, "delete") || strings.Contains(flow.Request.URL.Path, "delete_batch") || strings.Contains(flow.Request.URL.Path, "delete_all_closed") || strings.Contains(flow.Request.URL.Path, "delete_batch/check") || strings.Contains(flow.Request.URL.Path, "permanently_delete") || strings.Contains(flow.Request.URL.Path, "delete_project") {
		logger.Debug("Dropbox file delete restriction matched")
		return false
	}
	logger.Info("Dropbox file delete restriction not matched, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return true
}
