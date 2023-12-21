package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
)

func checkApplicationInBlockedList(tokenConfig *jwtOperations.ProxyToken, appName string) *CasbAppAccess {
	for i := 0; i < len(tokenConfig.AppConfig.AppsBlocked); i++ {
		if appName == tokenConfig.AppConfig.AppsBlocked[i] {
			return &CasbAppAccess{
				AppFound: true,
				Access:   false,
				Template: &RestrictionTemplate{
					RestrictionTemplateFile: ForbiddenRestrictionCasbTemplate,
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
	return &CasbAppAccess{AppFound: false, Access: false, Template: nil}
}
