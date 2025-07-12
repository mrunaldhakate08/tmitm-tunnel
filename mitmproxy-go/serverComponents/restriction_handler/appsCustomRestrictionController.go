package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
	"strings"
)

func checkApplicationInCustomRestrictedList(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, appName string, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var auditContext *restrictionStructures.RestrictionAuditContext
	var appFound bool
	appFound = false

	for applicationName, configurations := range parsedToken.AppConfig.AppCustomRestriction {
		if applicationName == appName {
			appFound = true
			for j := 0; j < len(configurations.RestrictionPolicies); j++ {
				casbAccess, restrictionTemplate, auditContext = EvaluateRestriction(flow, configurations.RestrictionPolicies[j], flowType, casbApp, restrictionTemplate, uuid, rcuid)
				if !casbAccess {
					if parsedToken.Auditing && auditContext != nil && appName != "public" && !strings.Contains(flow.Request.URL.Path, "favicon.ico") {
						go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
							Status:      restrictionStructures.GetAuditingStatus(auditContext.RestrictionType),
							Details:     auditContext.Details,
							IP:          utility.GetClientIp(flow),
							Path:        flow.Request.URL.Path,
							AppAccessed: appName,
							CasbApp:     casbApp,
							PolicyId:    configurations.RestrictionPolicyId,
							Policy:      configurations.RestrictionPolicies[j],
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
