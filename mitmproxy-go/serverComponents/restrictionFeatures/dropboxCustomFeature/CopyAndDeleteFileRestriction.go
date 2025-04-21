package dropboxCustomFeature

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"strings"
)

func DropboxFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Path, "copy_v2") || strings.Contains(flow.Request.URL.Path, "copy_batch_v2") || strings.Contains(flow.Request.URL.Path, "copy_batch/check_v2") || strings.Contains(flow.Request.URL.Path, "copy_reference/get") || strings.Contains(flow.Request.URL.Path, "copy_reference/save") {
		return false
	}
	return true
}

func DropboxFileDeleteRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Path, "delete") || strings.Contains(flow.Request.URL.Path, "delete_batch") || strings.Contains(flow.Request.URL.Path, "delete_all_closed") || strings.Contains(flow.Request.URL.Path, "delete_batch/check") || strings.Contains(flow.Request.URL.Path, "permanently_delete") || strings.Contains(flow.Request.URL.Path, "delete_project") {
		return false
	}
	return true
}
