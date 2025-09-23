package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string) (bool, *restrictionStructures.RestrictionTemplate) {

	sessionAccess := validateCasbSession(parsedJwtToken)
	if !sessionAccess {
		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  "(Your session is expired for this application. Please re-login and if the issue still persists contact your system admin.)",
		}
		return false, &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.UnAuthorizedRestrictionCasbTemplate, RestrictionContext: errContextMap}
	}

	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName, flowType, casbApp)
}
