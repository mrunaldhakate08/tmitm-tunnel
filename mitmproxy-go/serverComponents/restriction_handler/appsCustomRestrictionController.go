package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
)

func checkApplicationInCustomRestrictedList(flow *proxy.Flow, config *jwtOperations.ProxyToken, appName string) *CasbAppAccess {
	for applicationName, configurations := range config.AppConfig.AppCustomRestriction {
		if applicationName == appName {
			for j := 0; j < len(configurations.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate := EvaluateRestriction(flow, configurations.RestrictionPolicies[j])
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
