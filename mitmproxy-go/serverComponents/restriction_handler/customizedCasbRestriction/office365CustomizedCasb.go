package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/office365CustomFeature"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedOffice365RequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	logger := flow.Log
	logger.Info("Starting Office365 request restriction controller, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Office365 request restriction controller details - AppName: %s", appName)
	resultRestriction := &restrictionStructures.CasbAppAccess{Access: true, AppFound: false}
	var auditData *restrictionStructures.RestrictionAuditContext

	// restriction functions for OneDrive and SharePoint based on appName
	restrictions := make(map[string]struct {
		DisableCopy, DisableDelete bool
		CopyFunc, DeleteFunc       func(flow *proxy.Flow) bool
	})

	restrictions["onedrive"] = struct {
		DisableCopy, DisableDelete bool
		CopyFunc, DeleteFunc       func(flow *proxy.Flow) bool
	}{
		DisableCopy:   token.Office365CustomRestriction.Onedrive.DisableFileCopy,
		DisableDelete: token.Office365CustomRestriction.Onedrive.DisableFileDelete,
		CopyFunc:      office365CustomFeature.OnedriveFileCopyRestriction,
		DeleteFunc:    office365CustomFeature.OnedriveFileDeleteRestriction,
	}

	// Define a common restriction for SharePoint apps like excel, word and PowerPoint.
	commonRestriction := struct {
		DisableCopy, DisableDelete bool
		CopyFunc, DeleteFunc       func(flow *proxy.Flow) bool
	}{
		DisableCopy:   token.Office365CustomRestriction.Sharepoint.DisableFileCopy,
		DisableDelete: token.Office365CustomRestriction.Sharepoint.DisableFileDelete,
		CopyFunc:      office365CustomFeature.SharepointAppsFileCopyRestriction,
		DeleteFunc:    office365CustomFeature.SharepointAppsFileDeleteRestriction,
	}

	// using common restriction to sharepoints apps keys.
	restrictions["powerpoint"] = commonRestriction
	restrictions["excel"] = commonRestriction
	restrictions["word"] = commonRestriction

	// Apply restrictions if applicable
	if restriction, ok := restrictions[appName]; ok {
		switch {
		case restriction.DisableCopy && !restriction.CopyFunc(flow):
			resultRestriction.AppFound = true
			resultRestriction.Access = false
			auditData = &restrictionStructures.RestrictionAuditContext{
				Details:         "Un-Authorized try to make copy of file in : " + appName,
				RestrictionType: "OFFICE365_CUSTOM_COPY_FILE_RESTRICTION",
			}
		case restriction.DisableDelete && !restriction.DeleteFunc(flow):
			resultRestriction.AppFound = true
			resultRestriction.Access = false
			auditData = &restrictionStructures.RestrictionAuditContext{
				Details:         "Un-Authorized try to make deletion of file in : " + appName,
				RestrictionType: "OFFICE365_CUSTOM_DELETE_FILE_RESTRICTION",
			}
		}
	}
	logger.Info("Customized Office365 request restriction controller completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Office365 request restriction controller details - AppName: %s, Access: %t, AuditData: %+v", appName, resultRestriction.Access, auditData)
	return resultRestriction, auditData
}

func customizedOffice365ResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	return nil, nil
}
