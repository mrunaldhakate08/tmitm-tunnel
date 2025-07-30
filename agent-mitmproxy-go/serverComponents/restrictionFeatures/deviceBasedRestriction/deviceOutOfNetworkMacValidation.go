package deviceBasedRestriction

import (
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/utility"
)

func outOfNetworkMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, ipAddress string) bool {
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedIPAddresses, ipAddress)
}
