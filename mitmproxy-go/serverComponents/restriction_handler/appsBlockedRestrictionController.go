package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
)

func checkApplicationInBlockedList(tokenConfig *jwtOperations.ProxyToken, appName string) *CasbAppAccess {
	for i := 0; i < len(tokenConfig.AppConfig.AppsBlocked); i++ {
		if appName == tokenConfig.AppConfig.AppsBlocked[i] {
			return &CasbAppAccess{AppFound: true, Access: false, Template: &RestrictionTemplate{RestrictionTemplateFile: appBlockedCasbTemplate, RestrictionContext: map[string]interface{}{}}}
		}
	}
	return &CasbAppAccess{AppFound: false, Access: false, Template: nil}
}
