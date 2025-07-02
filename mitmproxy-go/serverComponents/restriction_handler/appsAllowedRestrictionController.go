package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInAllowedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	for i := 0; i < len(parsedToken.AppConfig.AppsAllowed); i++ {
		if appName == parsedToken.AppConfig.AppsAllowed[i] {
			if parsedToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
				go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
					Status:      restrictionStructures.GetAuditingStatus("ALLOWED"),
					Details:     "Un-Restricted application.",
					IP:          utility.GetClientIp(flow),
					Path:        flow.Request.URL.Path,
					AppAccessed: appName,
					CasbApp:     casbApp,
					PolicyId:    parsedToken.PolicyId,
					Policy:      nil,
				})
			}
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: nil}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
