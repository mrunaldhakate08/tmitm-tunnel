package restrictionHandler

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"strings"
)

func checkApplicationInAllowedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	for i := 0; i < len(parsedToken.AppConfig.AppsAllowed); i++ {
		if appName == parsedToken.AppConfig.AppsAllowed[i] {
			if parsedToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
			}
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: nil}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
