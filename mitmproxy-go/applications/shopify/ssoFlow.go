package shopify

import (
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

func InjectSSOCredentials(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	logger.SetRequestIDAndUUID(rcuid, uuid)
	logger.Info("Starting SSO credentials injection for shopify-non-plus")
	logger.Debug("SSO credentials injection details - JWTToken: %v, RequestHeader: %v, RequestURL: %s, RequestMethod: %s",
		jwtToken, flow.Request.Header, flow.Request.URL.String(), flow.Request.Method)

	// started SSO Credentials Injections
	logger.Info("Fetching user mapped credentials for shopify-non-plus")
	groupEmail, groupPassword := GetUserMappedCredentials(jwtToken, uuid, rcuid)
	if groupPassword == "" || groupEmail == "" {
		logger.Error("Error occurred while retrieving the SSO credentials for shopify-non-plus , GroupEmail: %s, groupPasswordContains: %v", groupEmail, groupPassword != "")
	} else {
		logger.Info("Updating SSO credentials for shopify-non-plus ")

		logger.Debug("Updating group email for shopify-non-plus, GroupEmail: %s", groupEmail)
		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "account[email]", groupEmail, uuid, rcuid)
		if update {
			logger.Info("Group Email has been successfully updated for shopify-non-plus")
			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Error occurred in updating the group Email for shopify-non-plus, GroupEmail: %s", groupEmail)
		}

		logger.Debug("Updating group password for shopify-non-plus, GroupEmail: %s GroupPasswordContains: %v", groupEmail, groupPassword != "")
		updatedValue, update = utility.UpdateQueryParam(string(flow.Request.Body), "account[password]", groupPassword, uuid, rcuid)
		if update {
			logger.Info("Group Password has been successfully updated for shopify-non-plus")
			flow.Request.Body = []byte(updatedValue)
		} else {
			logger.Error("Error occurred in updating the group Password for shopify-non-plus")
		}
	}
	logger.Info("SSO credentials injection completed for shopify-non-plus")
}

func GetUserMappedCredentials(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) (string, string) {
	logger.SetRequestIDAndUUID(rcuid, uuid)
	logger.Info("Starting user mapped credentials fetching for shopify-non-plus")
	logger.Debug("User mapped credentials fetching details - JWTToken: %v", jwtToken)

	var err error
	groupPassword := ""
	groupEmail := ""

	logger.Debug("Converting group ID from string to ObjectID for shopify-non-plus - GroupId: %s", jwtToken.GroupId)
	groupId, err := primitive.ObjectIDFromHex(jwtToken.GroupId)
	if err != nil {
		logger.Error("Error occurred in converting the group ID from string to ObjectID for shopify-non-plus: %v, Error: %v", jwtToken.GroupId, err)
	}
	logger.Debug("Successfully converted groupID into objectId so fetching group data for shopify-non-plus - GroupId: %v", groupId)
	groupData := mongoDbQueries.MongoFindOne("shopifynonplusgroups", bson.M{"_id": groupId})
	logger.Debug("Group data fetched for shopify-non-plus, GroupId: %v, GroupDataContains: %v", groupId, groupData != nil)

	logger.Debug("Converting group data to ShopifyNonPlusGroupsStruct for shopify-non-plus, GroupId: %v", groupId)
	groupDataJson := utility.ConvertToShopifyNonPlusGroupsStruct(groupData)
	logger.Debug("Group data converted to ShopifyNonPlusGroupsStruct for shopify-non-plus, GroupId: %v", groupId)

	logger.Debug("Converting application ID from string to ObjectID for shopify-non-plus - ApplicationId: %v", jwtToken.ApplicationId)
	appId, err := primitive.ObjectIDFromHex(jwtToken.ApplicationId)
	if err != nil {
		logger.Error("Error occurred in converting the application ID from string to ObjectID for shopify-non-plus: %v, Error: %v", jwtToken.ApplicationId, err)
	}
	logger.Debug("Successfully converted applicationID into objectId so fetching user data for shopify-non-plus - AppId: %v, GroupDataJson.Identifier: %v", appId, groupDataJson.Identifier)
	data, err := mongoDbQueries.MongoFindOneWithProjection("shopifynonplusproxies", bson.M{"_id": appId, "users.group_name": groupDataJson.Identifier}, bson.M{"customer_id": 1, "users.$": 1})
	if err != nil {
		logger.Error("Error occurred while retrieving the user data from database for shopify-non-plus - AppId: %v, GroupDataJson.Identifier: %v, Error: %v", appId, groupDataJson.Identifier, err)
		return "", ""
	}
	logger.Debug("Successfully retrieved user data from database for shopify-non-plus, groupEmail: %v appId: %v, proxyDataContains: %v", groupDataJson.Identifier, appId, data != nil)

	logger.Debug("Converting user data to ShopifyNonPlusProxiesStruct for shopify-non-plus, groupName: %v", groupDataJson.Identifier)
	dataJson := utility.ConvertToShopifyNonPlusProxiesStruct(data)
	logger.Debug("Fetching customer data for shopify-non-plus, customerId: %v", dataJson.CustomerID)
	customerData := mongoDbQueries.MongoFindOne("customers", bson.M{"_id": dataJson.CustomerID})
	logger.Debug("Customer data fetched for shopify-non-plus converting into CustomerStruct, customerId: %v, customerDataContains: %v", dataJson.CustomerID, customerData != nil)
	customerDataJson := utility.ConvertToCustomerStruct(customerData)
	logger.Debug("Customer data converted to CustomerStruct for shopify-non-plus, customerId: %v", dataJson.CustomerID)
	customersArr := dataJson.Users
	logger.Debug("Customers array fetched for shopify-non-plus, customerId: %v, customersArrContains: %v", dataJson.CustomerID, customersArr != nil)
	groupEmail = customersArr[0].Username
	logger.Debug("Group email fetched for shopify-non-plus from customersArr - GroupEmail: %v", groupEmail)

	logger.Debug("Decrypting password for shopify")
	groupPassword, err = cipher_suite.DecryptAES([]byte(customerDataJson.APIKey), customersArr[0].Password, []byte(customersArr[0].IvKey))
	if err != nil {
		logger.Error("Error occurred while decrypting the password for shopify for group email: %v - APIKeyContains: %v - PasswordContains: %v - IvKeyContains: %v - Error: %v", groupEmail, customerDataJson.APIKey != "", customersArr[0].Password != "", customersArr[0].IvKey != "", err)
		groupPassword = ""
	}
	logger.Debug("Password decrypted successfully for shopify-non-plus for group email: %v, groupPasswordContains: %v", groupEmail, groupPassword != "")
	logger.Info("User mapped credentials fetched successfully for shopify-non-plus")
	return groupEmail, groupPassword
}
