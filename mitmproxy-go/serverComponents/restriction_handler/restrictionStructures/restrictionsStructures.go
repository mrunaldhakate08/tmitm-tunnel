package restrictionStructures

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
)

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

type RestrictionAuditContext struct {
	RestrictionType string
	Details         string
}

const (
	IPBasedAccessRestriction         = "IP_BASED_ACCESS_RESTRICTION"          //IP based Access Restriction
	TimeBasedAccessRestriction       = "TIME_BASED_ACCESS_RESTRICTION"        //time based access restriction
	FileBasedAccessRestriction       = "FILE_BASED_ACCESS_RESTRICTION"        //file based access restriction
	FileFormatBasedAccessRestriction = "FILE_FORMAT_BASED_ACCESS_RESTRICTION" //file based access restriction
	LocationBasedAccessRestriction   = "LOCATION_BASED_ACCESS_RESTRICTION"    //location based access restriction
	InvalidSessionAccessRestriction  = "INVALID_SESSION_ACCESS_RESTRICTION"   //Invalid session  access restriction

	AuditingAllowedAppConstant = "ALLOWED_APP" //Allowed App
	AuditingBlockedAPPConstant = "BLOCKED_APP" //Blocked App
)

var ForbiddenRestrictionCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/error-template-403.html"
var UnAuthorizedRestrictionCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/error-template-401.html"
var DeviceRestrictionDeniedCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/device-verification-denied-template.html"
var DeviceRestrictionPendingCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/device-verification-pending-template.html"
var DeviceRestrictionUnverifiedDeviceCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/device-verification-unverified-template.html"
var DeviceRestrictionAgentNotFoundCasbTemplate = utility.GetWorkingDirectory() + "/serverComponents/resources/templates/device-verification-agent-not-found-template.html"

func GetAuditingStatus(key string) string {
	logger.Debug("Getting auditing status for key: %s", key)
	switch key {
	case "IP":
		return IPBasedAccessRestriction
	case "TIME":
		return TimeBasedAccessRestriction
	case "FILE_RESTRICT":
		return FileBasedAccessRestriction
	case "FILE_FORMAT_RESTRICT":
		return FileFormatBasedAccessRestriction
	case "COUNTRY_BASED_RESTRICT":
		return LocationBasedAccessRestriction
	case "SESSION":
		return InvalidSessionAccessRestriction
	case "ALLOWED":
		return AuditingAllowedAppConstant
	case "BLOCKED":
		return AuditingBlockedAPPConstant
	default:
		return "INVALID_KEY"
	}
}
