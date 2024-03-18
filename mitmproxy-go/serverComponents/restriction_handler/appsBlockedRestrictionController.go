package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkApplicationInBlockedList(tokenConfig *jwtOperations.ProxyToken, appName string) *restrictionStructures.CasbAppAccess {
	for i := 0; i < len(tokenConfig.AppConfig.AppsBlocked); i++ {
		if appName == tokenConfig.AppConfig.AppsBlocked[i] {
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
