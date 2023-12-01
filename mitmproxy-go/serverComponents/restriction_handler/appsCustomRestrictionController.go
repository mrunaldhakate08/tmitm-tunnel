package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
	"net/http"
)

func checkApplicationInCustomRestrictedList(request *http.Request, config *jwtOperations.ProxyToken, appName string) *CasbAppAccess {
	for applicationName, configurations := range config.AppConfig.AppCustomRestriction {
		if applicationName == appName {
			for j := 0; j < len(configurations.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate := EvaluateRestriction(request, configurations.RestrictionPolicies[j])
				if casbAccess == true {
					return &CasbAppAccess{AppFound: true, Access: true, Template: nil}
				} else {
					return &CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
				}
			}
		}
	}
	return &CasbAppAccess{AppFound: false, Access: false, Template: nil}
}
