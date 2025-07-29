package restrictionHandler

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func checkCompleteApplicationRestriction(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	for i := 0; i < len(parsedToken.RestrictionPolicies); i++ {
		casbAccess, restrictionTemplate, _ = EvaluateRestriction(flow, parsedToken.RestrictionPolicies[i], flowType, casbApp, restrictionTemplate, uuid, rcuid)
		if !casbAccess {
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
}
