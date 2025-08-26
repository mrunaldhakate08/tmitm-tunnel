package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
)

func enforcedMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string, logger *logger.Logger) bool {
	logger.Info("Evaluating enforced MAC validation")
	if _, exists := DeviceRestrictionDataJson.MacAddress[macAddress]; exists {
		logger.Debug("Enforced MAC validation passed")
		return true
	} else {
		logger.Debug("Enforced MAC validation failed")
		return false
	}
}
