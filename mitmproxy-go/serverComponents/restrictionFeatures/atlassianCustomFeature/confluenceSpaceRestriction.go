package atlassianCustomFeature

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func ConfluenceSpaceAccessHandler(requestPath string, ConfluenceSpaceData jwtOperations.AtlassianConfluenceSpace, uuid string, rcuid string) (bool, string) {
	logger.SetRequestID(uuid)
	logger.Info("Evaluating Confluence space access")
	logger.Debug("Evaluating Confluence space access - RequestPath: %s, ConfluenceSpaceData: %+v", requestPath, ConfluenceSpaceData)
	for i := 0; i < len(ConfluenceSpaceData.List); i++ {
		if strings.Contains(requestPath, ConfluenceSpaceData.List[i].Name) {
			logger.Debug("Confluence space access matched - RequestPath: %s, ConfluenceSpaceDataName: %s, ConfluenceSpaceDataAccess: %s", requestPath, ConfluenceSpaceData.List[i].Name, ConfluenceSpaceData.List[i].Access)
			return ConfluenceSpaceData.List[i].Access, ConfluenceSpaceData.List[i].Name
		}
	}
	logger.Info("Confluence space access not matched")
	logger.Debug("Confluence space access not matched - RequestPath: %s, ConfluenceSpaceData: %+v", requestPath, ConfluenceSpaceData)
	return ConfluenceSpaceData.ParentAccess, ""
}
