package restrictionHandler

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/services/grpcService"
	"mitmproxy-go/utility"
)

func checkCompleteApplicationRestriction(flow *proxy.Flow, parsedToken *jwtOperations.ProxyToken, flowType string, casbApp string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	logger.SetRequestID(uuid)
	logger.Info("Starting complete application restriction evaluation")
	logger.Debug("Complete application restriction evaluation details - CasbApp: %s, RestrictionPolicies: %v", casbApp, parsedToken.RestrictionPolicies)
	var casbAccess bool
	var restrictionTemplate *restrictionStructures.RestrictionTemplate
	var auditContext *restrictionStructures.RestrictionAuditContext
	for i := 0; i < len(parsedToken.RestrictionPolicies); i++ {
		logger.Debug("Evaluating restriction policy %+v for %s", parsedToken.RestrictionPolicies[i], casbApp)
		casbAccess, restrictionTemplate, auditContext = EvaluateRestriction(flow, parsedToken.RestrictionPolicies[i], flowType, casbApp, restrictionTemplate, uuid, rcuid)
		if !casbAccess {
			if parsedToken.Auditing && auditContext != nil {
				logger.Debug("Preparing audit for complete application restriction for %s", casbApp)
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
			logger.Info("Complete application restriction evaluation completed for %s - Access: %t", casbApp, false)
			return &restrictionStructures.CasbAppAccess{AppFound: true, Access: false, Template: restrictionTemplate}
		}
	}
	logger.Info("Complete application restriction evaluation completed for %s - Access: %t", casbApp, true)
	return &restrictionStructures.CasbAppAccess{AppFound: true, Access: true, Template: restrictionTemplate}
}
