package restrictionHandler

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkApplicationInBlockedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	for i := 0; i < len(parsedToken.AppConfig.AppsBlocked); i++ {
		if appName == parsedToken.AppConfig.AppsBlocked[i] {
			return &restrictionStructures.CasbAppAccess{
				AppFound: true,
				Access:   false,
				Template: &restrictionStructures.RestrictionTemplate{
					RestrictionContext: map[string]string{
						"{ErrorCode}": "403",
						"{h1}":        "Access Denied",
						"{p1}":        "This resource is blocked by your system admin.",
						"{p2}":        "Please contact your system administrator for further assistance regarding this issue.",
					},
				},
			}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
