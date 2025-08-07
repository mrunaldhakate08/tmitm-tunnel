package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/utility"
)

func pooledMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string) bool {
	logger.Info("Evaluating pooled MAC validation")
	logger.Debug("Evaluating pooled MAC validation - DeviceRestrictionDataJson: %+v, MacAddress: %s", DeviceRestrictionDataJson, macAddress)
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedMacAddresses, macAddress)
}
