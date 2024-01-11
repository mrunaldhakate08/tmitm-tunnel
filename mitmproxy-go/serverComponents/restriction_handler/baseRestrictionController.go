package restrictionHandler

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/ipRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/timeBasedRestriction"
	"mitmproxy-go/utility"
	"strings"
)

func EvaluateRestriction(flow *proxy.Flow, policy *jwtOperations.RestrictionPolicy) (bool, *RestrictionTemplate) {
	allowed := false

	var resultRestrictionTemplate *RestrictionTemplate

	switch policy.Type {
	case "NO_RESTRICTION_TYPE":
		{
			allowed = true
			resultRestrictionTemplate = nil
		}
	case "IP":
		{
			accessControl := false
			requestIP := strings.Split(utility.GetClientIp(flow), ":")
			if policy.AccessControl == "allow" {
				accessControl = true
			}

			allowed = ipRestriction.IpRestrictionHandler(policy.Config, accessControl, requestIP[0])
			if !allowed {
				context := map[string]string{
					"{ErrorCode}":    "403",
					"{ErrorMessage}": "Access Forbidden",
					"{ErrorBody-1}":  "Access to this resource on this server is denied.",
					"{ErrorBody-2}":  "Your connected network <span style=\"font-size: 2vh;\">(" + requestIP[0] + ")</span> which is not an whitelisted network",
				}
				resultRestrictionTemplate = &RestrictionTemplate{RestrictionTemplateFile: ForbiddenRestrictionCasbTemplate, RestrictionContext: context}
			}
		}
	case "TIME":
		{
			if len(policy.Config) != 3 {
				allowed = false
			} else {
				allowed = timeBasedRestriction.TimeBasedRestrictionHandler(policy.Config[0], policy.Config[1], policy.Config[2], policy.AccessControl)

				if !allowed {
					context := map[string]string{
						"{ErrorCode}":    "403",
						"{ErrorMessage}": "Access Forbidden",
						"{ErrorBody-1}":  "You are not Allowed to Access this resource in this time period.",
						"{ErrorBody-2}":  "Allowed Time Period :&nbsp;<code style=\"color: red\">" + policy.Config[0] + " to " + policy.Config[1] + " (" + policy.Config[2] + ")</code>",
					}
					resultRestrictionTemplate = &RestrictionTemplate{RestrictionTemplateFile: ForbiddenRestrictionCasbTemplate, RestrictionContext: context}

				}
			}
		}

	case "FILE_RESTRICT":
		{
			// File Restriction Code Based on requirements [There is a parameter added in token for casb application name accordingly trigger the function]
		}
	default:
		{
			context := map[string]string{
				"{ErrorCode}":    "403",
				"{ErrorMessage}": "Access Forbidden",
				"{ErrorBody-1}":  "You are not Allowed to Access this resource in this time period.",
				"{ErrorBody-2}":  "Allowed Time Period :&nbsp;<code style=\"color: red\">" + policy.Config[0] + " to " + policy.Config[1] + " (" + policy.Config[2] + ")</code>",
			}
			resultRestrictionTemplate = &RestrictionTemplate{RestrictionTemplateFile: ForbiddenRestrictionCasbTemplate, RestrictionContext: context}

		}
	}
	return allowed, resultRestrictionTemplate
}

func getApplicationRestrictionAccess(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken, appName string) (bool, *RestrictionTemplate) {

	if appName == "" {
		completeAppRestrictionRestriction := checkCompleteApplicationRestriction(flow, parsedJwtToken)
		return completeAppRestrictionRestriction.Access, completeAppRestrictionRestriction.Template
	}

	isCustomApplication := checkApplicationInCustomRestrictedList(flow, parsedJwtToken, appName)
	if isCustomApplication.AppFound == true {
		return isCustomApplication.Access, isCustomApplication.Template
	}

	isRestrictedApplication := checkApplicationInRestrictedList(flow, parsedJwtToken, appName)
	if isRestrictedApplication.AppFound == true {
		return isRestrictedApplication.Access, isRestrictedApplication.Template
	}

	isBlockedApplication := checkApplicationInBlockedList(parsedJwtToken, appName)
	if isBlockedApplication.AppFound == true {
		return isBlockedApplication.Access, isBlockedApplication.Template
	}

	isAllowedApplication := checkApplicationInAllowedList(parsedJwtToken, appName)
	if isAllowedApplication.AppFound == true {
		return isAllowedApplication.Access, isAllowedApplication.Template
	}

	return false, nil
}

func getCasbApplicationSignInUrl(casbApp string) string {
	switch casbApp {
	case "shopify":
		{
			return "https://admin.shopify.com/login"
		}
	case "o365":
		{
			return ""
		}
	case "atlassian":
		{
			return ""
		}
	default:
		return "https://" + envConfig.RetrieveMoApiConfig().HostNameRP + "/login"
	}
}
