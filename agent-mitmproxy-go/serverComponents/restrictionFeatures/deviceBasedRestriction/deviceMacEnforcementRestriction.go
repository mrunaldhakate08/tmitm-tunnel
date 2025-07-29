package deviceBasedRestriction

import (
	jwtOperations "agent-mitmproxy-go/serverComponents/jwt_operations"
)

func enforcedMacValidation(DeviceRestrictionDataJson jwtOperations.DeviceRestrictionDataType, macAddress string) bool {
	if _, exists := DeviceRestrictionDataJson.MacAddress[macAddress]; exists {
		return true
	} else {
		return false
	}
}
