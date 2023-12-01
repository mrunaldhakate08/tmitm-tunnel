package restrictionHandler

import "mitmproxy-go/utility"

type RestrictionTemplate struct {
	RestrictionTemplateFile string
	RestrictionContext      map[string]interface{}
}

type CasbAppAccess struct {
	AppFound bool
	Access   bool
	Template *RestrictionTemplate
}

var ipRestrictionCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/ip-restriction-casb.html"
var appBlockedCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/app-blocked-casb.html"
var timeRestrictionCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/time-restriction-casb.html"
var sessionTimeoutCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/session-timeout-casb.html"
var unauthorizedJwtAccessCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/unauthorized-jwt-access-casb.html"
