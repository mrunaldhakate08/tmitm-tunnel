package deviceBasedRestriction

import (
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
	"agent-mitmproxy-go/utility"
)

func pooledMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string) bool {
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedMacAddresses, macAddress)
}
