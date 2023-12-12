package restrictionHandler

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/ipRestriction"
	"mitmproxy-go/serverComponents/restrictionFeatures/timeBasedRestriction"
	"mitmproxy-go/utility"
	"net/http"
	"strings"
)

func EvaluateRestriction(request *http.Request, policy *jwtOperations.RestrictionPolicy) (bool, *RestrictionTemplate) {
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
			requestIP := strings.Split(utility.GetClientIp(request), ":")
			if policy.AccessControl == "allow" {
				accessControl = true
			}

			allowed = ipRestriction.IpRestrictionHandler(policy.Config, accessControl, requestIP[0])

			if !allowed {
				resultRestrictionTemplate.RestrictionTemplateFile = ipRestrictionCasbTemplate
				resultRestrictionTemplate.RestrictionContext = map[string]interface{}{
					"IpAddress": requestIP[0],
				}
			}
		}
	case "TIME":
		{
			if len(policy.Config) != 3 {
				allowed = false
			} else {
				allowed = timeBasedRestriction.TimeBasedRestrictionHandler(policy.Config[0], policy.Config[1], policy.Config[2], policy.AccessControl)

				if !allowed {
					resultRestrictionTemplate.RestrictionTemplateFile = timeRestrictionCasbTemplate
					resultRestrictionTemplate.RestrictionContext = map[string]interface{}{
						"StartTime": "requestIP[0]",
						"EndTime":   "requestIP[0]",
						"TimeZone":  "requestIP[0]",
					}
				}
			}
		}

	case "FILE_RESTRICT":
		{
			// File Restriction Code Based on requirements [There is a parameter added in token for casb application name accordingly trigger the function]
		}
	}
	return allowed, resultRestrictionTemplate
}

func getApplicationRestrictionAccess(request *http.Request, config *jwtOperations.ProxyToken, appName string) (bool, *RestrictionTemplate) {
	isCustomApplication := checkApplicationInCustomRestrictedList(request, config, appName)
	if isCustomApplication.AppFound == true {
		return isCustomApplication.Access, isCustomApplication.Template
	}

	isRestrictedApplication := checkApplicationInRestrictedList(request, config, appName)
	if isRestrictedApplication.AppFound == true {
		return isRestrictedApplication.Access, isRestrictedApplication.Template
	}

	isBlockedApplication := checkApplicationInBlockedList(config, appName)
	if isBlockedApplication.AppFound == true {
		return isBlockedApplication.Access, isBlockedApplication.Template
	}

	isAllowedApplication := checkApplicationInAllowedList(config, appName)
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
