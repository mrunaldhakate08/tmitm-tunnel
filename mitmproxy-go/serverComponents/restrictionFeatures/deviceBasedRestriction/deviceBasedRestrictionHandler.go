package deviceBasedRestriction

import (
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/serverComponents/restriction_handler/restrictionStructures"
	"mitmproxy-go/utility"
)

func DeviceVerificationHandler(flow *proxy.Flow, parsedJwtToken *jwtOperations.ProxyToken) (bool, *restrictionStructures.RestrictionTemplate) {
	logger.Info("Starting device verification handler")

	deviceRestrictionData := parsedJwtToken.DeviceRestrictionData

	macAddressEncrypted := flow.Request.Header.Get("Macaddress")
	logger.Debug("Encrypted MAC address in request header - EncryptedMAC: %s", macAddressEncrypted)
	macAddress, err := cipher_suite.DecryptXOR(macAddressEncrypted, envConfig.RetrieveAuthConfig().DeviceRestrictionEncryptionKey)
	if err != nil {
		logger.Error("Failed to decrypt MAC address - EncryptedMAC: %s, Error: %v", macAddressEncrypted, err)
		return false, &restrictionStructures.RestrictionTemplate{
			RestrictionTemplateFile: restrictionStructures.DeviceRestrictionUnverifiedDeviceCasbTemplate,
			RestrictionContext:      nil,
			BodyInjection:           nil,
			IsBodyInjection:         false,
		}
	}
	if !((deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, utility.GetClientIp(flow))) || (deviceRestrictionData.PoolWhitelisting && pooledMacValidation(deviceRestrictionData, macAddress))) {
		logger.Debug("Mac Address Details : Status %v", deviceRestrictionData.MacAddress[macAddress])
		switch deviceRestrictionData.MacAddress[macAddress] {
		case "approved":
			{
				if !enforcedMacValidation(deviceRestrictionData, macAddress) {
					logger.Debug("Enforcement validation failed, returning denied template")
					return false, &restrictionStructures.RestrictionTemplate{
						RestrictionTemplateFile: restrictionStructures.DeviceRestrictionDeniedCasbTemplate,
						RestrictionContext:      nil,
						BodyInjection:           nil,
						IsBodyInjection:         false,
					}
				}
				logger.Debug("Enforcement validation passed, returning true")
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
	logger.Debug("MAC address not found in device restriction data, returning true")
	return true, nil
}
