package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/atlassianCustomFeature"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedAtlassianRequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string) *restrictionStructures.CasbAppAccess {

	var resultRestriction *restrictionStructures.CasbAppAccess

	resultRestriction.Access = true

	switch appName {
	case "jira":
		{
			if len(token.AtlassianCustomRestriction.Jira.ProjectAccess.Boards) > 0 {
				resultRestriction.Access = atlassianCustomFeature.JiraBoardAccessHandler(flow.Request.URL.Path, token.AtlassianCustomRestriction.Jira.ProjectAccess)
				if !resultRestriction.Access {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this JIRA Board on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to access this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestriction.Template = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			} else {
				resultRestriction.Access = token.AtlassianCustomRestriction.Jira.ProjectAccess.ParentAccess
			}
		}
	case "confluence":
		{
			if len(token.AtlassianCustomRestriction.Confluence.SpaceAccess.List) > 0 {
				resultRestriction.Access = atlassianCustomFeature.ConfluenceSpaceAccessHandler(flow.Request.URL.Path, token.AtlassianCustomRestriction.Confluence.SpaceAccess)
				if !resultRestriction.Access {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "Access to this Confluence Space on this server is denied.",
						"{ErrorBody-2}":  "<code style=\"color: red\">You are not allowed to access this resource.<br>Please contact your system administrator for access to this resource. </code>",
					}
					resultRestriction.Template = &restrictionStructures.RestrictionTemplate{RestrictionTemplateFile: restrictionStructures.ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
				}
			} else {
				resultRestriction.Access = token.AtlassianCustomRestriction.Confluence.SpaceAccess.ParentAccess
			}
		}
	}
	return resultRestriction
}

func customizedAtlassianResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string) *restrictionStructures.CasbAppAccess {
	return nil
}
