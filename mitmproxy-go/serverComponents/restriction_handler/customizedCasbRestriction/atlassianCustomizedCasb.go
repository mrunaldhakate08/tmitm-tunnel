package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/atlassianCustomFeature"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedAtlassianRequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	logger := flow.Log
	logger.Info("Starting customized Atlassian request restriction controller, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Atlassian request restriction controller details - AppName: %s", appName)
	resultRestriction := &restrictionStructures.CasbAppAccess{Access: true, AppFound: false}
	var auditData *restrictionStructures.RestrictionAuditContext

	switch appName {
	case "jira":
		{
			logger.Debug("Checking JIRA board access")
			if len(token.AtlassianCustomRestriction.Jira.ProjectAccess.Boards) > 0 {
				var jiraBoardName string
				resultRestriction.Access, jiraBoardName = atlassianCustomFeature.JiraBoardAccessHandler(flow.Request.URL.Path, token.AtlassianCustomRestriction.Jira.ProjectAccess, logger)
				logger.Debug("JIRA Board Path: %s - Access: %t - Board: %s", flow.Request.URL.Path, resultRestriction.Access, jiraBoardName)
				if !resultRestriction.Access {
					logger.Debug("JIRA board access denied")
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this JIRA Board on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to access this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestriction.Template = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
					auditData = &restrictionStructures.RestrictionAuditContext{
						Details:         "Un-Authorized access to the JIRA Board: " + jiraBoardName,
						RestrictionType: "ATLASSIAN_JIRA_CUSTOM_BOARD_RESTRICTION",
					}
				}
			} else {
				logger.Debug("No JIRA board access found, checking parent access")
				resultRestriction.Access = token.AtlassianCustomRestriction.Jira.ProjectAccess.ParentAccess
			}
		}
	case "confluence":
		{
			logger.Debug("Checking Confluence space access")
			if len(token.AtlassianCustomRestriction.Confluence.SpaceAccess.List) > 0 {
				var confluenceSpaceName string
				resultRestriction.Access, confluenceSpaceName = atlassianCustomFeature.ConfluenceSpaceAccessHandler(flow.Request.URL.Path, token.AtlassianCustomRestriction.Confluence.SpaceAccess, logger)
				logger.Debug("Confluence Access: %t for Space: %s", resultRestriction.Access, confluenceSpaceName)
				if !resultRestriction.Access {
					logger.Debug("Confluence space access denied")
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this Confluence Space on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to access this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestriction.Template = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
					auditData = &restrictionStructures.RestrictionAuditContext{
						Details:         "Un-Authorized access to the JIRA Board: " + confluenceSpaceName,
						RestrictionType: "ATLASSIAN_JIRA_CUSTOM_BOARD_RESTRICTION",
					}
				}
			} else {
				logger.Debug("No Confluence space access found, checking parent access")
				resultRestriction.Access = token.AtlassianCustomRestriction.Confluence.SpaceAccess.ParentAccess
			}
		}
	}
	logger.Info("Customized Atlassian request restriction controller completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Atlassian request restriction controller details - AppName: %s, Access: %t, AuditData: %+v", appName, resultRestriction.Access, auditData)
	return resultRestriction, auditData
}

func customizedAtlassianResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	return nil, nil
}
