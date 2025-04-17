package deviceBasedRestriction

import (
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
)

func pooledMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string) bool {
	return utility.StringContainsInArr(DeviceRestrictionDataJson.WhitelistedMacAddresses, macAddress)
}
