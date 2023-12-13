package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string) (bool, *RestrictionTemplate) {

	//sessionAccess := validateCasbSession(parsedToken)
	//if !sessionAccess {
	//	return false, &RestrictionTemplate{RestrictionTemplateFile: sessionTimeoutCasbTemplate, RestrictionContext: map[string]string{"SignInUrl": getCasbApplicationSignInUrl(parsedToken.CasbApplication)}}
	//}

	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName)
}
