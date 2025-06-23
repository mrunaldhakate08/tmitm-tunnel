package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInRestrictedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {

	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var auditContext *restrictionStructures.RestrictionAuditContext
	var appFound bool
	appFound = false

	for i := 0; i < len(parsedToken.AppConfig.AppRestriction); i++ {
		if appName == parsedToken.AppConfig.AppRestriction[i] {
			appFound = true
			for j := 0; j < len(parsedToken.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate, auditContext = EvaluateRestriction(flow, parsedToken.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate, uuid, rcuid)
				if !casbAccess {
					if parsedToken.Auditing && auditContext != nil && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
						go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
							Status:      restrictionStructures.GetAuditingStatus(auditContext.RestrictionType),
							Details:     auditContext.Details,
							IP:          utility.GetClientIp(flow),
							Path:        flow.Request.URL.Path,
							AppAccessed: appName,
							CasbApp:     casbApp,
							PolicyId:    parsedToken.PolicyId,
							Policy:      parsedToken.RestrictionPolicies[j],
						})
					}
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
