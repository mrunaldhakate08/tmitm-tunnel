package restrictionHandler

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkApplicationInCustomRestrictedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var appFound bool
	appFound = false

	for applicationName, configurations := range parsedToken.AppConfig.AppCustomRestriction {
		if applicationName == appName {
			appFound = true
			for j := 0; j < len(configurations.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate, _ = EvaluateRestriction(flow, configurations.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate, uuid, rcuid)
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
