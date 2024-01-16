importScripts('../applications/utilities.js');

function setAccessToken(requestFormData, tabid){
    const accessToken = requestFormData.at[0];
    const RelayState = requestFormData.rs[0];
    const methodType = requestFormData.mt[0];
    const applicationType = requestFormData.ta[0];
    const actionUrl = requestFormData.au[0];
    const SAMLResponseArr = requestFormData.sr[0];



    if(applicationType != undefined){
      saveAccessToken(applicationType, accessToken);
    }else{
      console.log("Application type not found");
    }

    if(methodType.toLowerCase() == "get"){
      setTimeout(function() {
        chrome.tabs.update(tabid, { url: actionUrl });
      }, 5000);
    }
    if(methodType.toLowerCase() == "post"){
      setTimeout(function() {
        saveFormPostData(SAMLResponseArr,RelayState,actionUrl)
        chrome.tabs.update(tabid, { url: "https://local.miniorange.com/set-access-token?isAuthorized=true" });
    }, 5000);

    }
}

  //set the access token with the application type
function saveAccessToken(applicationType, accessToken){
    storage.get("moExtensionConfig", function(config){
      config.moExtensionConfig[applicationType].access_token = accessToken;
      storage.set({ moExtensionConfig: config.moExtensionConfig }, () => {
      });
      })
}