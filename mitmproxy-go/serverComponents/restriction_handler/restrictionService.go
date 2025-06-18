package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func RestrictionServiceCASB(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) (bool, *restrictionStructures.RestrictionTemplate) {
	sessionAccess := validateCasbSession(parsedJwtToken)
	if !sessionAccess {
		errContextMap := map[string]string{
			"{ErrorCode}":    "401",
			"{ErrorMessage}": "Un-Authorized Access",
			"{ErrorBody-1}":  "Access to this resource denied due to invalid session!",
			"{ErrorBody-2}":  `(Please <u><a href="/miniorange-casb/clear-session?appName=` + casbApp + `">click here</a></u> to reset it. Once reset, you will be able to log in again. If the issue persists, contact your system administrator.)`,
		}
		if parsedJwtToken.Auditing && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
			go grpcService.PrepareAudit(parsedJwtToken, &grpcService.AuditingContext{
				Status:      restrictionStructures.GetAuditingStatus("SESSION"),
				Details:     "",
				IP:          utility.GetClientIp(flow),
				Path:        flow.Request.URL.Path,
				PolicyId:    "",
				AppAccessed: appName,
				CasbApp:     casbApp,
			})
		}
		return false, &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.UnAuthorizedRestrictionCasbTemplate, RestrictionContext: errContextMap}
	}

	return getApplicationRestrictionAccess(flow, parsedJwtToken, appName, flowType, casbApp, uuid, rcuid)
}
