package office365CustomFeature

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

func OnedriveFileCopyRestriction(flow *proxy.Flow) bool {
	return true
}

func OnedriveFileDeleteRestriction(flow *proxy.Flow) bool {
	return true
}

func SharepointFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.String(), "CreateCopyJobs") || strings.Contains(flow.Request.URL.String(), "/hostuploadhandler.ashx") || (strings.Contains(flow.Request.URL.Host, "officeapps.live.com") || strings.Contains(flow.Request.URL.Host, ".sharepoint.com")) && strings.Contains(flow.Request.URL.String(), "sharepointsaveashandler.ashx") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler.ashx") || strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler.ashx") {
		return false
	}
	return true
}

func SharepointFileDeleteRestriction(flow *proxy.Flow) bool {
	if regexp.MustCompile(`_api\/[^\/]+\/drives\/[^\/]+\/items`).MatchString(flow.Request.URL.Path) {
		return false
	}
	return true
}
