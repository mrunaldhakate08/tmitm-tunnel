package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkCompleteApplicationRestriction(flow *proxy.Flow, config *jwtOperations.ProxyToken, flowType string, casbApp string) *restrictionStructures.CasbAppAccess {
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	for i := 0; i < len(config.RestrictionPolicies); i++ {
		casbAccess, restrictionTemplate = EvaluateRestriction(flow, config.RestrictionPolicies[i], flowType, casbApp, restrictionTemplate)
		if !casbAccess {
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: false, Access: true, Template: restrictionTemplate}
}
