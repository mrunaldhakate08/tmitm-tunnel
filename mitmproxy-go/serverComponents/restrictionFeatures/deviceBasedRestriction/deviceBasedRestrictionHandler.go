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
	logger := flow.Log
	logger.Info("Starting device verification handler, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())

	deviceRestrictionData := parsedJwtToken.DeviceRestrictionData

	// if Ip Whitelisting is enabled, check if the client IP is whitelisted
	// and MAC address is not required for verification
	if deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, utility.GetClientIp(flow), logger) {
		return true, nil
	}

	macAddressEncrypted := flow.Request.Header.Get("Macaddress")
	logger.Debug("Encrypted MAC address in request header - EncryptedMAC: %s", macAddressEncrypted)
	macAddress, err := cipher_suite.DecryptXOR(macAddressEncrypted, envConfig.RetrieveAuthConfig().DeviceRestrictionEncryptionKey, logger)
	if err != nil {
		logger.Error("Failed to decrypt MAC address - EncryptedMAC: %s, Error: %v", macAddressEncrypted, err)
		return false, &restrictionStructures.RestrictionTemplate{
			RestrictionTemplateFile: restrictionStructures.DeviceRestrictionAgentNotFoundCasbTemplate,
			RestrictionContext:      nil,
			BodyInjection:           nil,
			IsBodyInjection:         false,
		}
	}
	if !((deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, utility.GetClientIp(flow), logger)) || (deviceRestrictionData.PoolWhitelisting && pooledMacValidation(deviceRestrictionData, macAddress, logger))) {
		logger.Debug("Mac Address Details : Status %v", deviceRestrictionData.MacAddress[macAddress])
		switch deviceRestrictionData.MacAddress[macAddress] {
		case "approved":
			{
				if !enforcedMacValidation(deviceRestrictionData, macAddress, logger) {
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
	logger.Info("Device verification handler completed, IP: %s, URL: %s", flow.Request.Header.Get("X-Forwarded-For"), flow.Request.URL.String())
	return true, nil
}
