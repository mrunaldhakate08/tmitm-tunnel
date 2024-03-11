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
        chrome.tabs.update(tabid, { url: "https://proxy.miniorange.com/set-access-token?isAuthorized=true" });
    }, 5000);

    }
}

  //set the access token with the application type
function saveAccessToken(applicationType, accessToken){
  isIncognitoWindow = checkWindow();
  chrome.windows.getCurrent({ populate: true }, function (currentWindow) {
    storage.get("moExtensionConfig", function(config){
      if(currentWindow.incognito == true){
        config.moExtensionConfig[applicationType].private_window_access_token = accessToken;  
      }
      else{
        config.moExtensionConfig[applicationType].access_token = accessToken;
      }
      //enabling proxy here
      chrome.runtime.sendMessage({action: "enableProxy"}, async function() {
        if (chrome.runtime.lastError) {
          console.error("Lost recieving end while enabling proxy");
        }
      });
      storage.set({ moExtensionConfig: config.moExtensionConfig }, () => {
      });
      storage.set({"overrideLocalStorage":false});
    })
  });
}