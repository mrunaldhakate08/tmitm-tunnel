package office365CustomFeature

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

func OnedriveFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Host, "officeapps.live.com") && (strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler") || strings.Contains(flow.Request.URL.Path, "sharepointsaveashandler") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler") || strings.HasSuffix(flow.Request.URL.Path, "/hostuploadhandler.ashx")) {
		return false
	}
	return true
}

func OnedriveFileDeleteRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Path, "me/drive/items") {
		return false
	}
	return true
}

func SharepointFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Path, "CreateCopyJobs") || strings.HasSuffix(flow.Request.URL.Path, "/hostuploadhandler.ashx") || (strings.HasSuffix(flow.Request.URL.Path, "/sharepointsaveashandler.ashx") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler") || strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler")) {
		return false
	}
	return true
}

func SharepointFileDeleteRestriction(flow *proxy.Flow) bool {
	if (strings.Contains(flow.Request.URL.Path, "_api/$batch") && strings.Contains(string(flow.Request.Body), "recycle")) || regexp.MustCompile(`_api\/[^\/]+\/drives\/[^\/]+\/items`).MatchString(flow.Request.URL.Path) {
		return false
	}
	return true
}
