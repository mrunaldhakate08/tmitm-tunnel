package office365CustomFeature

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"regexp"
	"strings"
)

func OnedriveFileCopyRestriction(flow *proxy.Flow) bool {
	if strings.Contains(flow.Request.URL.Host, "officeapps.live.com") && strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler") || strings.Contains(flow.Request.URL.Path, "sharepointsaveashandler") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler") {
		return false
	}
	return true
}

func OnedriveFileDeleteRestriction(flow *proxy.Flow) bool {
	return true
}

func SharepointFileCopyRestriction(flow *proxy.Flow) bool {
	fmt.Println("hiii", flow.Request.URL)
	if strings.Contains(flow.Request.URL.Path, "CreateCopyJobs") || strings.HasSuffix(flow.Request.URL.Path, "/hostuploadhandler.ashx") || strings.Contains(flow.Request.URL.Host, "sharepoint.com") && strings.Contains(flow.Request.URL.Path, "sharepointsaveashandler") || strings.Contains(flow.Request.URL.Path, "ppthostuploadhandler") || strings.Contains(flow.Request.URL.Path, "pptsharepointsaveashandler") {
		fmt.Println("hiii - restrict")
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
