package restrictionHandler

import (
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
	"net/http"
)

func RestrictionServiceCASB(request *http.Request, cookieName string, appName string) (bool, *RestrictionTemplate) {
	rawToken, err := utility.GetCookieValue(request, cookieName)
	if err != nil {
		return false, &RestrictionTemplate{RestrictionTemplateFile: unauthorizedJwtAccessCasbTemplate, RestrictionContext: map[string]interface{}{}}
	}

	parsedToken, err := jwtOperations.ParseJWTToken(rawToken)
	if err != nil {
		return false, &RestrictionTemplate{RestrictionTemplateFile: unauthorizedJwtAccessCasbTemplate, RestrictionContext: map[string]interface{}{}}
	}

	sessionAccess := validateCasbSession(parsedToken)
	if !sessionAccess {
		return false, &RestrictionTemplate{RestrictionTemplateFile: sessionTimeoutCasbTemplate, RestrictionContext: map[string]interface{}{"SignInUrl": getCasbApplicationSignInUrl(parsedToken.CasbApplication)}}
	}

	return getApplicationRestrictionAccess(request, parsedToken, appName)
}
