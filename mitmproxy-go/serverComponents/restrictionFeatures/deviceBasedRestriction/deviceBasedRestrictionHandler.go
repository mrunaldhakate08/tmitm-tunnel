package deviceBasedRestriction

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/utility"
)

func DeviceVerificationHandler(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken) (bool, *restrictionStructures.RestrictionTemplate) {
	deviceRestrictionData := parsedJwtToken.DeviceRestrictionData

	// if Ip Whitelisting is enabled, check if the client IP is whitelisted
	// and MAC address is not required for verification
	if deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, utility.GetClientIp(flow)) {
		return true, nil
	}

	macAddressEncrypted := flow.Request.Header.Get("Macaddress")
	macAddress, err := cipher_suite.DecryptXOR(macAddressEncrypted, envConfig.RetrieveAuthConfig().DeviceRestrictionEncryptionKey)
	if err != nil {
		return false, &restrictionStructures.RestrictionTemplate{
			RestrictionTemplateFile: restrictionStructures.DeviceRestrictionAgentNotFoundCasbTemplate,
			RestrictionContext:      nil,
			BodyInjection:           nil,
			IsBodyInjection:         false,
		}
	}
	if !((deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, utility.GetClientIp(flow))) || (deviceRestrictionData.PoolWhitelisting && pooledMacValidation(deviceRestrictionData, macAddress))) {
		switch deviceRestrictionData.MacAddress[macAddress] {
		case "approved":
			{
				if !enforcedMacValidation(deviceRestrictionData, macAddress) {
					return false, &restrictionStructures.RestrictionTemplate{
						RestrictionTemplateFile: restrictionStructures.DeviceRestrictionDeniedCasbTemplate,
						RestrictionContext:      nil,
						BodyInjection:           nil,
						IsBodyInjection:         false,
					}
				}
				return true, nil
			}
		case "pending":
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionPendingCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		case "denied":
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionDeniedCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		case "unverified-device":
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionUnverifiedDeviceCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		default:
			{
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionUnverifiedDeviceCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		}
	}
	return true, nil
}
