package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
)

func checkApplicationInAllowedList(config *jwtOperations.ProxyToken, appName string) *CasbAppAccess {
	for i := 0; i < len(config.AppConfig.AppsAllowed); i++ {
		if appName == config.AppConfig.AppsAllowed[i] {
			return &CasbAppAccess{AppFound: true, Access: true, Template: nil}
		}
	}
	return &CasbAppAccess{AppFound: false, Access: false, Template: nil}
}
