package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
)

func pooledMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string, logger *logger.Logger) bool {
	logger.Info("Evaluating pooled MAC validation")
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedMacAddresses, macAddress, logger)
}
