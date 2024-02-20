package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string) (bool, *restrictionStructures.RestrictionTemplate) {

	//sessionAccess := validateCasbSession(parsedToken)
	//if !sessionAccess {
	//	return false, &RestrictionTemplate{RestrictionTemplateFile: sessionTimeoutCasbTemplate, RestrictionContext: map[string]string{"SignInUrl": getCasbApplicationSignInUrl(parsedToken.CasbApplication)}}
	//}

	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName, flowType, casbApp)
}
