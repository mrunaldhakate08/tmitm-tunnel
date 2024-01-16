package shopify

import (
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/serverComponents/cipher_suite"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/mongoDbQueries"
	"mitmproxy-go/utility"
)

func InjectSsoPassword(flow *proxy.Flow, jwtToken *jwtOperations.ProxyToken) {
	userEmail, exists := utility.GetQueryParam(string(flow.Request.Body), "account[email]")
	if exists {
		fmt.Println("jwtToken.Email : ", jwtToken.Email)
		if userEmail == jwtToken.Email {
			password := GetAccountCredentials(jwtToken)
			fmt.Println("password: ", password)
			updatedValue, update := utility.UpdateQueryParam(string(flow.Request.Body), "account[password]", password)
			if update {
				flow.Request.Body = []byte(updatedValue)
			}
		}
	}
}

func GetAccountCredentials(jwtToken *jwtOperations.ProxyToken) string {
	var err error
	decryptedPwd := ""
	appId, err := primitive.ObjectIDFromHex(jwtToken.ApplicationId)
	if err != nil {
		fmt.Println("err in AppID : ", err)
	}
	fmt.Println("appId: ", appId)

	data, err := mongoDbQueries.MongoFindOneWithProjection("shopifynonplusproxies", bson.M{"_id": appId, "users.username": jwtToken.Email}, bson.M{"customer_id": 1, "users.$": 1})
	if err != nil {
		fmt.Println("Error Occurred in finding User: ", err)
		return ""
	}
	fmt.Println("data : ", data)

	dataJson := utility.ConvertToShopifyNonPlusProxiesStruct(data)
	fmt.Println("dataJson: ", jwtToken.Email)

	customerData := mongoDbQueries.MongoFindOne("customers", bson.M{"_id": dataJson.CustomerID})
	customerDataJson := utility.ConvertToCustomerStruct(customerData)
	customersArr := dataJson.Users

	decryptedPwd, err = cipher_suite.DecryptAES([]byte(customerDataJson.APIKey), customersArr[0].Password, []byte(customersArr[0].IvKey))
	if err != nil {
		decryptedPwd = ""
	}

	return decryptedPwd
}
