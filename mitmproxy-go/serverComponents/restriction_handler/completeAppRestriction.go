package restrictionHandler

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
)

func checkCompleteApplicationRestriction(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var auditContext *restrictionStructures.RestrictionAuditContext
	for i := 0; i < len(parsedToken.RestrictionPolicies); i++ {
		casbAccess, restrictionTemplate, auditContext = EvaluateRestriction(flow, parsedToken.RestrictionPolicies[i], flowType, casbApp, restrictionTemplate, uuid, rcuid)
		if !casbAccess {
			if parsedToken.Auditing && auditContext != nil {
				go grpcService.PrepareAudit(parsedToken, &grpcService.AuditingContext{
					Status:      restrictionStructures.GetAuditingStatus(auditContext.RestrictionType),
					Details:     auditContext.Details,
					IP:          utility.GetClientIp(flow),
					Path:        flow.Request.URL.Path,
					AppAccessed: "",
					PolicyId:    parsedToken.PolicyId,
					CasbApp:     casbApp,
				})
			}
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
		}
	}
	return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
}
