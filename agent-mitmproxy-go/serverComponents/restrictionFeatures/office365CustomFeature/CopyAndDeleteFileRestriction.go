package office365CustomFeature

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"net/http"
	"regexp"
	"strings"
)

func OnedriveFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Path, "CreateCopyJobs") {
		return false
	}
	return true
}

func OnedriveFileDeleteRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Path, "me/drive/items") || (regexp.MustCompile(`_api\/[^\/]+\/drives\/[^\/]+\/items`).MatchString(flow.Request.URL.Path) && flow.Request.Method == http.MethodDelete) || strings.Contains(flow.Request.URL.Path, "_api/$batch") {
		return false
	}
	return true
}

func SharepointAppsFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.HasSuffix(flow.Request.URL.Path, "/hostuploadhandler.ashx") || (strings.HasSuffix(flow.Request.URL.Path, "/sharepointsaveashandler.ashx") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler") || strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler")) {
		return false
	}
	return true
}

func SharepointAppsFileDeleteRestriction(flow *proxy.Flow) bool {
	if strings.Contains(string(flow.Request.Body), "recycle") || strings.Contains(string(flow.Request.URL.RawQuery), "DeleteFile") {
		return false
	}
	return true
}
