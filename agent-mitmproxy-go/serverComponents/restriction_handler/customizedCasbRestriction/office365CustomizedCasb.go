package customizedCasbRestriction

import (
	"agent-mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/serverComponents/restrictionFeatures/office365CustomFeature"
	"agent-mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
)

func customizedOffice365RequestRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	resultRestriction := &restrictionStructures.CasbAppAccess{Access: true, AppFound: false}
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
			resultRestriction.Template = &restrictionStructures.RestrictionTemplate{
				RestrictionContext: map[string]string{
					"{ErrorCode}": "403",
					"{h1}":        "Access Denied",
					"{p1}":        "This request has been blocked by the application security policy.",
					"{p2}":        "Operation blocked by MiniOrange CASB restriction Policy",
				},
			}

		case restriction.DisableDelete && !restriction.DeleteFunc(flow):
			resultRestriction.AppFound = true
			resultRestriction.Access = false
			resultRestriction.Template = &restrictionStructures.RestrictionTemplate{
				RestrictionContext: map[string]string{
					"{ErrorCode}": "403",
					"{h1}":        "Access Denied",
					"{p1}":        "This request has been blocked by the application security policy.",
					"{p2}":        "Operation blocked by MiniOrange CASB restriction Policy",
				},
			}
		}
	}
	return resultRestriction
}

func customizedOffice365ResponseRestrictionController(flow *proxy.Flow, token *jwtOperations.ProxyToken, appName string, uuid string, rcuid string) *restrictionStructures.CasbAppAccess {
	return nil
}
