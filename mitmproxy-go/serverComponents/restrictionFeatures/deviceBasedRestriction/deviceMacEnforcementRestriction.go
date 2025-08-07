package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
)

func enforcedMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string) bool {
	logger.Info("Evaluating enforced MAC validation")
	logger.Debug("Evaluating enforced MAC validation - DeviceRestrictionDataJson: %+v, MacAddress: %s", DeviceRestrictionDataJson, macAddress)
	if _, exists := DeviceRestrictionDataJson.MacAddress[macAddress]; exists {
		logger.Debug("Enforced MAC validation passed - MacAddress: %s", macAddress)
		return true
	} else {
		logger.Debug("Enforced MAC validation failed - MacAddress: %s", macAddress)
		return false
	}
}
