package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
)

func outOfNetworkMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, ipAddress string) bool {
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedIPAddresses, ipAddress)
}
