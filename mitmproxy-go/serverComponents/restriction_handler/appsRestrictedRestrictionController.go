package restrictionHandler

import (
	"fmt"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkApplicationInRestrictedList(flow *proxy.Flow, config *jwtOperations.ProxyToken, appName string, flowType string, casbApp string) *restrictionStructures.CasbAppAccess {
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var appFound bool
	appFound = false
	for i := 0; i < len(config.AppConfig.AppRestriction); i++ {
		if appName == config.AppConfig.AppRestriction[i] {
			appFound =true
			for j := 0; j < len(config.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate = EvaluateRestriction(flow, config.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate)
				if !casbAccess {
					return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
				}
			}
		}
	}
	if appFound && casbAccess {
		return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: restrictionTemplate}
}
