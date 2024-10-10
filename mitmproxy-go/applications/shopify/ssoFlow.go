package shopify

import (
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

func InjectSSOCredentials(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) {
	funcName := "func InjectSSOCredentials(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string)"

	// started SSO Credentials Injections
	groupEmail, groupPassword := GetUserMappedCredentials(jwtToken, uuid, rcuid)
	if groupPassword == "" || groupEmail == "" {
		go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
			"groupEmail":    groupEmail,
			"groupPassword": groupPassword,
		}, "Error occurred in updating the group Email.", "Error occurred while retrieving the SSO credentials.")
	} else {
		go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
			"groupEmail":    groupEmail,
			"groupPassword": "****************",
		}, "Retrieved the groupEmail and groupPassword.")

		updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "account[email]", groupEmail, uuid, rcuid)
		if update {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
				"groupEmail": groupEmail,
			}, "Group Email has been successfully updated.")
			flow.Request.Body = []byte(updatedValue)
		} else {
			go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
				"groupEmail": groupEmail,
			}, "Error occurred in updating the group Email.", "Invalid group ID received in token to fetch mapped email or 'account[email]' form field name is changed.")
		}

		updatedValue, update = utility.UpdateQueryParam(string(flow.Request.Body), "account[password]", groupPassword, uuid, rcuid)
		if update {
			go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{}, "Group Password has been successfully updated.")
			flow.Request.Body = []byte(updatedValue)
		} else {
			go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
				"groupEmail": groupEmail,
			}, "Error occurred in updating the group Email.", "Invalid group ID received in token to fetch password or 'account[password]' form field name is changed.")
		}
	}
}

func GetUserMappedCredentials(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) (string, string) {
	funcName := "func GetUserMappedCredentials(jwtToken *jwtOperations.ProxyToken, uuid string, rcuid string) (string, string)"

	var err error
	groupPassword := ""
	groupEmail := ""

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
		"jwtToken.GroupId": jwtToken.GroupId,
	}, "User mapping credentials fetching flow initiated.")

	groupId, err := primitive.ObjectIDFromHex(jwtToken.GroupId)
	if err != nil {
		go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
			"groupEmail":       groupEmail,
			"jwtToken.GroupId": jwtToken.GroupId,
		}, err.Error(), "Invalid group ID format.")
	}
	groupData := mongoDbQueries.MongoFindOne("shopifynonplusgroups", bson.M{"_id": groupId})
	groupDataJson := utility.ConvertToShopifyNonPlusGroupsStruct(groupData)

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
		"groupDataJson.Identifier": groupDataJson.Identifier,
	}, "Group identifier fetched successfully.")

	appId, err := primitive.ObjectIDFromHex(jwtToken.ApplicationId)
	if err != nil {
		go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
			"groupEmail":             groupEmail,
			"jwtToken.GroupId":       jwtToken.GroupId,
			"jwtToken.ApplicationId": jwtToken.ApplicationId,
		}, err.Error(), "Invalid application ID format.")
	}

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
		"application-id": appId,
	}, "Application ID fetched successfully.")

	data, err := mongoDbQueries.MongoFindOneWithProjection("shopifynonplusproxies", bson.M{"_id": appId, "users.group_name": groupDataJson.Identifier}, bson.M{"customer_id": 1, "users.$": 1})
	if err != nil {
		go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
			"groupEmail":             groupEmail,
			"jwtToken.GroupId":       jwtToken.GroupId,
			"jwtToken.ApplicationId": jwtToken.ApplicationId,
		}, err.Error(), "Error occurred while retrieving the credentials from database.")
		return "", ""
	}

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{}, "SSO credentials data retrieved successfully.")

	dataJson := utility.ConvertToShopifyNonPlusProxiesStruct(data)
	customerData := mongoDbQueries.MongoFindOne("customers", bson.M{"_id": dataJson.CustomerID})
	customerDataJson := utility.ConvertToCustomerStruct(customerData)
	customersArr := dataJson.Users
	groupEmail = customersArr[0].Username

	go server_log_recorder.WriteDebugLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{
		"customersArr[0].Username": customersArr[0].Username,
		"customersArr[0].Password": "*************",
		"customersArr[0].IvKey":    "*************",
		"customerDataJson.APIKey":  "*************",
	}, "Accessing SSO credentials data.")

	groupPassword, err = cipher_suite.DecryptAES([]byte(customerDataJson.APIKey), customersArr[0].Password, []byte(customersArr[0].IvKey))
	if err != nil {
		go server_log_recorder.WriteErrorLog(casbAppName, uuid, rcuid, filePath+"/ssoFlow.go", packageName, funcName, map[string]interface{}{}, err.Error(), "Error occurred while decrypting the password.")
		groupPassword = ""
	}

	return groupEmail, groupPassword
}
