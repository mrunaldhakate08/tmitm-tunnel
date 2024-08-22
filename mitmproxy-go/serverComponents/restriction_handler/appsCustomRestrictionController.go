package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkApplicationInCustomRestrictedList(flow *proxy.Flow, config *jwtOperations.ProxyToken, appName string, flowType string, casbApp string) *restrictionStructures.CasbAppAccess {
	fmt.Println("checkApplicationInCustomRestrictedList")
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var appFound bool
	appFound = false
	for applicationName, configurations := range config.AppConfig.AppCustomRestriction {
		if applicationName == appName {
			appFound = true
			for j := 0; j < len(configurations.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate = EvaluateRestriction(flow, configurations.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate)
				if !casbAccess {
					return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
				}
			}
		}
	}
	if appFound && casbAccess {
		return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: nil}
}
