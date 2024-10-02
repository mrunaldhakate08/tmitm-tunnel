package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/office365CustomFeature"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedOffice365RequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	resultRestriction := &restrictionStructures.CasbAppAccess{Access: true, AppFound: false}
	var auditData *restrictionStructures.RestrictionAuditContext

	// restriction functions for OneDrive and SharePoint based on appName
	restrictions := map[string]struct {
		DisableCopy, DisableDelete bool
		CopyFunc, DeleteFunc       func(flow *proxy.Flow) bool
	}{
		"onedrive": {
			DisableCopy:   token.Office365CustomRestriction.Onedrive.DisableFileCopy,
			DisableDelete: token.Office365CustomRestriction.Onedrive.DisableFileDelete,
			CopyFunc:      office365CustomFeature.OnedriveFileCopyRestriction,
			DeleteFunc:    office365CustomFeature.OnedriveFileDeleteRestriction,
		},
		"sharepoint": {
			DisableCopy:   token.Office365CustomRestriction.Sharepoint.DisableFileCopy,
			DisableDelete: token.Office365CustomRestriction.Sharepoint.DisableFileDelete,
			CopyFunc:      office365CustomFeature.SharepointFileCopyRestriction,
			DeleteFunc:    office365CustomFeature.SharepointFileDeleteRestriction,
		},
	}

	// Apply restrictions if applicable
	if restriction, ok := restrictions[appName]; ok {
		switch {
		case restriction.DisableCopy && !restriction.CopyFunc(flow):
			{
				resultRestriction.AppFound = true
				resultRestriction.Access = false
				resultRestriction.Template = nil
				auditData = &restrictionStructures.RestrictionAuditContext{
					Details:         "Un-Authorized try to make copy of file in : " + appName,
					RestrictionType: "OFFICE365_CUSTOM_COPY_FILE_RESTRICTION",
				}
			}
		case restriction.DisableDelete && !restriction.DeleteFunc(flow):
			{
				resultRestriction.AppFound = true
				resultRestriction.Access = false
				resultRestriction.Template = nil
				auditData = &restrictionStructures.RestrictionAuditContext{
					Details:         "Un-Authorized try to make deletion of file in : " + appName,
					RestrictionType: "OFFICE365_CUSTOM_DELETE_FILE_RESTRICTION",
				}
			}
		}
	}
	return resultRestriction, auditData
}

func customizedOffice365ResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	return nil, nil
}
