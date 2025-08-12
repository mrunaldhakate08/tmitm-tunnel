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
	logger.Debug("Device verification details - URL: %s, Headers: %+v, ParsedJwtToken Contains: %+v", flow.Request.URL.String(), flow.Request.Header, parsedJwtToken != nil)

	deviceRestrictionData := parsedJwtToken.DeviceRestrictionData
	logger.Debug("Device restriction data retrieved from parsed JWT token - DeviceRestrictionData %+v", deviceRestrictionData)

	logger.Debug("Extracting MAC address from request header")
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
	logger.Debug("MAC address decrypted successfully - DecryptedMAC: %s", macAddress)
	if !((deviceRestrictionData.NetworkWhitelisting && outOfNetworkMacValidation(deviceRestrictionData, utility.GetClientIp(flow))) || (deviceRestrictionData.PoolWhitelisting && pooledMacValidation(deviceRestrictionData, macAddress))) {
		switch deviceRestrictionData.MacAddress[macAddress] {
		case "approved":
			{
				logger.Debug("MAC address approved, performing enforcement validation")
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
				logger.Debug("MAC address pending, returning pending template")
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionPendingCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		case "denied":
			{
				logger.Debug("MAC address denied, returning denied template")
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionDeniedCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		case "unverified-device":
			{
				logger.Debug("MAC address unverified, returning denied template")
				return false, &restrictionStructures.RestrictionTemplate{
					RestrictionTemplateFile: restrictionStructures.DeviceRestrictionUnverifiedDeviceCasbTemplate,
					RestrictionContext:      nil,
					BodyInjection:           nil,
					IsBodyInjection:         false,
				}
			}
		default:
			{
				logger.Debug("MAC address unknown, returning denied template")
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
