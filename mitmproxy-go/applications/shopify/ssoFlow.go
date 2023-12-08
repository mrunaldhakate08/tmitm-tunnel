package shopify

import (
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"mitmproxy-go/envConfig"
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
	appId, _ := primitive.ObjectIDFromHex(jwtToken.ApplicationId)
	fmt.Println("appId: ", appId)

	data := mongoDbQueries.MongoFindOne("shopifynonplusproxies", bson.M{"_id": appId})
	fmt.Println("data : ", data)

	dataJson := utility.ConvertToShopifyUsersStruct(data)
	fmt.Println("dataJson: ", jwtToken.Email)
	customersArr := dataJson.Users

	for i := 0; i < len(customersArr); i++ {
		if customersArr[i].UserName == jwtToken.Email {
			decryptedPwd, err = cipher_suite.DecryptAES([]byte(envConfig.RetrieveAuthConfig().AesEncryptionKey), customersArr[i].Password, []byte(customersArr[i].IvKey))
			if err != nil {
				decryptedPwd = ""
			}
		}
	}

	return decryptedPwd
}
