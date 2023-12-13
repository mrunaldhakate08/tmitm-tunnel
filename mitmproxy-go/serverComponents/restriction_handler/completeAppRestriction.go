package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
)

func checkCompleteApplicationRestriction(flow *proxy.Flow, config *jwtOperations.ProxyToken) *CasbAppAccess {
	for i := 0; i < len(config.RestrictionPolicies); i++ {
		casbAccess, restrictionTemplate := EvaluateRestriction(flow, config.RestrictionPolicies[i])
		if casbAccess == true {
			return &CasbAppAccess{AppFound: true, Access: true, Template: nil}
		} else {
			return &CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
		}
	}
	return &CasbAppAccess{AppFound: false, Access: false, Template: nil}
}
