package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkApplicationInAllowedList(config *jwtOperations.ProxyToken, appName string) *restrictionStructures.CasbAppAccess {
	for i := 0; i < len(config.AppConfig.AppsAllowed); i++ {
		if appName == config.AppConfig.AppsAllowed[i] {
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: nil}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: false, Template: nil}
}
