// Initializing the storage to set the Access token
var storage = chrome.storage.local;

// We are targeting the window onload page event to get the value of JWT
window.onload = (event) => {
  var url = new URL(window.location.href);
  let searchParams = new URLSearchParams(url.search);
  storage.get("moExtensionConfig", function(config){
    if(config.moExtensionConfig.state.is_extension_enabled == true){

      document.body.style.display = 'none';

      //call the common endpoint
      chrome.runtime.sendMessage({action: "getAccessToken"},function(response) {
        
      if(response.data){
        //Retrieve the values of query parameters
        console.log(response.data);
        let accessToken = response.data.MOjwt;
        let SAMLResponse = response.data.SAMLResponse;

        let RelayState = response.data.RelayState;
        let actionUrl = response.data.ActionURL;
        let applicationType = response.data.ApplicationType;
        SAMLResponse = SAMLResponse.replace(/ /g, "+");
        if(applicationType == "redirect"){
            
          if(config.moExtensionConfig.shopify_non_plus.sso.enable == true || config.moExtensionConfig.shopify_non_plus.multi_staff.enable == true || config.moExtensionConfig.shopify_non_plus.casb.enable == true){
            config.moExtensionConfig.shopify_non_plus.access_token = accessToken;
            window.location.href =actionUrl;
          }
        }
        if(applicationType == "post"){
          if(config.moExtensionConfig.shopify_plus.enable == true){
            config.moExtensionConfig.shopify_plus.access_token = accessToken;
          }
          if(config.moExtensionConfig.google.enable == true){
            config.moExtensionConfig.google.access_token = accessToken;
          }
          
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
          form.appendChild(createHiddenField('SAMLResponse', SAMLResponse));
          form.appendChild(createHiddenField('RelayState', RelayState));
    
          document.body.appendChild(form);
          form.submit();
        }
      }
      });
  
    }
  });
  }
// };



