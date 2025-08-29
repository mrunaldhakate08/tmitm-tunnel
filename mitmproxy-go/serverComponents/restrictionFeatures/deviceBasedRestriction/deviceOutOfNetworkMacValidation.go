package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
)

func outOfNetworkMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, ipAddress string, logger *logger.Logger) bool {
	logger.Info("Evaluating out-of-network MAC validation")
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedIPAddresses, ipAddress, logger)
}
