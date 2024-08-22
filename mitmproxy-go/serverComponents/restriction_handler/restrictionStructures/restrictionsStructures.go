package restrictionStructures

import "mitmproxy-go/utility"

type RestrictionTemplate struct {
	RestrictionTemplateFile string
	RestrictionContext      map[string]string
	BodyInjection           map[string][][]byte
	IsBodyInjection         bool
}

type CasbAppAccess struct {
	AppFound bool
	Access   bool
	Template *RestrictionTemplate
}

var ForbiddenRestrictionCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/error-template-403.html"
var UnAuthorizedRestrictionCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/error-template-401.html"
