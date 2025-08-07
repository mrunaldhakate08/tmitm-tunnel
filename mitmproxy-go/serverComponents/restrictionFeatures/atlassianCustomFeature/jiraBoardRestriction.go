package atlassianCustomFeature

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
	"strings"
)

func JiraBoardAccessHandler(requestPath string, jiraProjData jwtOperations.AtlassianJiraProject, uuid string, rcuid string) (bool, string) {
	logger.SetRequestID(uuid)
	logger.Info("Evaluating Jira board access")
	logger.Debug("Evaluating Jira board access - RequestPath: %s, JiraProjData: %+v", requestPath, jiraProjData)
	for i := 0; i < len(jiraProjData.Boards); i++ {
		if strings.Contains(requestPath, jiraProjData.Boards[i].Name) {
			logger.Debug("Jira board access matched - RequestPath: %s, JiraProjDataName: %s, JiraProjDataAccess: %s", requestPath, jiraProjData.Boards[i].Name, jiraProjData.Boards[i].Access)
			return jiraProjData.Boards[i].Access, jiraProjData.Boards[i].Name
		}
	}
	logger.Info("Jira board access not matched")
	logger.Debug("Jira board access not matched - RequestPath: %s, JiraProjData: %+v", requestPath, jiraProjData)
	return jiraProjData.ParentAccess, ""
}
