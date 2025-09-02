package customizedCasbRestriction

import (
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restrictionFeatures/dropboxCustomFeature"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedDropboxRequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	logger := flow.Log
	logger.Info("Starting Dropbox request restriction controller, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Dropbox request restriction controller details - AppName: %s", appName)

	resultRestriction := &restrictionStructures.CasbAppAccess{Access: true, AppFound: false}
	var auditData *restrictionStructures.RestrictionAuditContext

	// restriction functions for dropbox based on appName
	restrictions := make(map[string]struct {
		DisableCopy, DisableDelete bool
		CopyFunc, DeleteFunc       func(flow *proxy.Flow) bool
	})
	// Define a common restriction for dropbox.
	restrictions["dropbox"] = struct {
		DisableCopy, DisableDelete bool
		CopyFunc, DeleteFunc       func(flow *proxy.Flow) bool
	}{
		DisableCopy:   token.DropboxCustomRestriction.Dropbox.DisableFileCopy,
		DisableDelete: token.DropboxCustomRestriction.Dropbox.DisableFileDelete,
		CopyFunc:      dropboxCustomFeature.DropboxFileCopyRestriction,
		DeleteFunc:    dropboxCustomFeature.DropboxFileDeleteRestriction,
	}

	// Apply restrictions if applicable
	if restriction, ok := restrictions[appName]; ok {
		switch {
		case restriction.DisableCopy && !restriction.CopyFunc(flow):
			resultRestriction.AppFound = true
			resultRestriction.Access = false
			auditData = &restrictionStructures.RestrictionAuditContext{
				Details:         "Un-Authorized try to make copy of file in : " + appName,
				RestrictionType: "DROPBOX_CUSTOM_COPY_FILE_RESTRICTION",
			}
		case restriction.DisableDelete && !restriction.DeleteFunc(flow):
			resultRestriction.AppFound = true
			resultRestriction.Access = false
			auditData = &restrictionStructures.RestrictionAuditContext{
				Details:         "Un-Authorized try to make deletion of file in : " + appName,
				RestrictionType: "DROPBOX_CUSTOM_DELETE_FILE_RESTRICTION",
			}
		}
	}
	logger.Info("Customized Dropbox request restriction controller completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	logger.Debug("Customized Dropbox request restriction controller details - AppName: %s, Access: %t, AuditData: %+v", appName, resultRestriction.Access, auditData)
	return resultRestriction, auditData
}

func customizedDropboxResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) (*restrictionStructures.CasbAppAccess, *restrictionStructures.RestrictionAuditContext) {
	return nil, nil
}
