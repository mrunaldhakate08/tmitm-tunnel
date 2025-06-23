package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInBlockedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	for i := 0; i < len(parsedToken.AppConfig.AppsBlocked); i++ {
		if appName == parsedToken.AppConfig.AppsBlocked[i] {
			if parsedToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
				go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
					Status:      restrictionStructures.GetAuditingStatus("BLOCKED"),
					Details:     "Blocked Application",
					IP:          utility.GetClientIp(flow),
					Path:        flow.Request.URL.Path,
					AppAccessed: appName,
					CasbApp:     casbApp,
					PolicyId:    parsedToken.PolicyId,
					Policy:      nil,
				})
			}
			return &restrictionStructures.CasbAppAccess{
				AppFound: true,
				Access:   false,
				Template: &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate,
					RestrictionContext: map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Forbidden Access",
						"{ErrorBody-1}":  "This resource is blocked by your system admin.",
						"{ErrorBody-2}":  "Please contact your system administrator for further assistance regarding this issue.",
					},
				},
			}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
