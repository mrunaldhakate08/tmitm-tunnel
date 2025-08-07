package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
)

func outOfNetworkMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, ipAddress string) bool {
	logger.Info("Evaluating out-of-network MAC validation")
	logger.Debug("Evaluating out-of-network MAC validation - DeviceRestrictionDataJson: %+v, IpAddress: %s", DeviceRestrictionDataJson, ipAddress)
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedIPAddresses, ipAddress)
}
