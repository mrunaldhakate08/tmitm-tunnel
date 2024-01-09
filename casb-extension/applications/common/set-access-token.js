function setAccessToken(requestFormData, tabid){
    const accessToken = requestFormData.at[0];
    const RelayState = requestFormData.rs[0];
    const methodType = requestFormData.mt[0];
    const applicationType = requestFormData.ta[0];
    const actionUrl = requestFormData.au[0];
    const SAMLResponseArr = requestFormData.sr[0];
    const timestamp = requestFormData.ts[0];
    const ifactor = requestFormData.iv[0];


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
      
      //get jump factor
      if(timestamp[ifactor] %9 ==0){
        jump = (timestamp[ifactor]+ifactor)%9;
      }else{
        jump = timestamp[ifactor];
      }
      
      samlData = getSAMLResponseStr(SAMLResponseArr,jump);
      samlData = samlData.replace(/ /g, "+");
      // Inject script to make a form POST
      const form = document.createElement('form');
      form.method = 'post';
      form.action = actionUrl; // URL without query parameters
      // Create hidden fields
      const createHiddenField = (name, value) => {
        const hiddenField = document.createElement('input');
        hiddenField.type = 'hidden';
        hiddenField.name = name;
        hiddenField.value = value;
        return hiddenField;
      };
      // Append hidden fields to the form
      form.appendChild(createHiddenField('SAMLResponse', samlData));
      form.appendChild(createHiddenField('RelayState', RelayState));
      document.body.appendChild(form);
      form.submit();
    }
}

  //reorder saml resposne
function getSAMLResponseStr(SAMLResponseArr,jump){
    const srdata='';
    if (SAMLResponseArr.length !== 10) {
        throw new Error("Array must contain exactly 10 elements");
    }
    for (let i = 0; i < 9; i++) {
        const newPosition = (i + 9 - jump % 9) % 9;
        srdata =srdata+ SAMLResponseArr[i];
    }
    srdata =srdata+ SAMLResponseArr[9];
    return srdata;
}

  //set the access token with the application type
function saveAccessToken(applicationType, accessToken){
    storage.get("moExtensionConfig", function(config){
      config.moExtensionConfig[applicationType].access_token = accessToken;
      storage.set({ moExtensionConfig: config.moExtensionConfig }, () => {
      });
      })
}