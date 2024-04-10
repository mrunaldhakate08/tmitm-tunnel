/*
This script handles the login form to autofill the form and submit it.
Before submitting the form, the script upadtes the session status in the chrome storage.
*/

var storage = chrome.storage.local;

/*
Observe changes in the DOM and incvoke the fuction for every changes made in the DOM.
Once the submit button is enable automate submit action.
*/
function handleMutations(mutationsList, observer) {
  const loginForm = document.getElementById('login_form');
  if (loginForm) {
    appendLoadedContent();
    const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
    LBtn.click();
    observer.disconnect();
  }
}

function appendLoadedContent() {
  const styleContent = `
  <style>
    body > *:not(.mo-center) {
      display: none;
    }

    .mo-center {
      position: absolute;
      top: 50%;
      left: 50%;
      -ms-transform: translate(-50%, -50%);
      transform: translate(-50%, -50%);
    }

    .mo-loader {
      border: 16px solid #f3f3f3;
      border-radius: 50%;
      border-top: 16px solid #3498db;
      width: 120px;
      height: 120px;
      -webkit-animation: spin 2s linear infinite;
      animation: spin 2s linear infinite;
    }

    @-webkit-keyframes spin {
      0% { -webkit-transform: rotate(0deg); }
      100% { -webkit-transform: rotate(360deg); }
    }

    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
  </style>
`;

// HTML content for the loader
const divContent = `
  <div class='mo-center'>
    <div class='mo-loader'></div>
  </div>
`;

// Create style and div elements
const styleElement = document.createElement('div');
styleElement.innerHTML = styleContent;

const divElement = document.createElement('div');
divElement.innerHTML = divContent;

// Append style and div elements to the document
document.head.appendChild(styleElement);
document.body.appendChild(divElement);
}

/*
Get the extesion status, get the session status and enable/disble proxy accordingly.
*/
window.onload = (event) => {
  chrome.runtime.sendMessage({action: "isExtensionEnabled"},function(response) {
    var isEnabled = response.extStatus;
    if (isEnabled) {

        storage.get(["session_exists","moExtensionConfig"], function(conf){
          // const email_feild=document.getElementById('account_email');
          var email_feild;
          var email_inputs=document.querySelectorAll('input[type="email"]');
          if(email_inputs.length ==1 ){
            email_feild =email_inputs[0]; 
          }  
          if(conf.moExtensionConfig.shopify_non_plus.sso.enable ==true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable ==true){
            
            //get moproxy token cookie value for shopify
            chrome.runtime.sendMessage({action: "getCookieValue", cookie_domain:app_constants.shopify.mo_proxy_cookie_domain, cookie_name:app_constants.shopify.mo_proxy_token_name}, function(cookies) {
              
              //handle proxy on/off on the basis of enabled features if session exists 
              if(conf.session_exists==true){
                
                //handle CASB
                if( conf.moExtensionConfig.shopify_non_plus.casb.enable ==true && conf.moExtensionConfig.shopify_plus.enable ==true){
                  chrome.runtime.sendMessage({action: "enableProxy"}, function(proxyres) {
                  });
                }else if( conf.moExtensionConfig.shopify_non_plus.sso.enable ==true && conf.moExtensionConfig.shopify_non_plus.multi_staff.enable ==true){
                  //disable proxy in other cases
                  chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
                  });
                }

              }else if(conf.session_exists != true && cookies.cookie_value != "default"){
                
                //if session does not exists, interact as the fresh login
                // hide email feild div while loging in and auto submit password
                
                // var input_wrapper = document.getElementsByClassName('next-input-wrapper polaris-uplift-input-wrapper')[0];
                var input_wrapper = email_feild.parentElement;
                input_wrapper.style.display='none';

                // var continue_wrapper=document.getElementsByClassName('ui-button__text')[0];
                var continue_wrapper=document.querySelectorAll('button[type="submit"]')[0]
                continue_wrapper.innerHTML='Login with miniOrange';

                //auto-fill email field if token is not default
                if(email_feild){
                  chrome.runtime.sendMessage({action: "getCookieValue", cookie_domain:app_constants.shopify.mo_proxy_cookie_domain, cookie_name:app_constants.shopify.mo_scap_email_cookie_name}, function(moCookies) {
                    email_feild.value=moCookies.cookie_value;
                  })
                  // email_feild.value="demouser1@clementinesecurity.com";
                }else{
                  console.log("email field not found!");
                }
              }
            });

            // chrome.runtime.sendMessage({action: "checkIncognitoWindow"}, function(response) {
            //   if(response.isIncognitoWindow == true){
            //     varAccessToken="private_window_access_token";
            //   }else{
            //     varAccessToken="access_token";
            //   }


            //   if(conf.session_exists==true){
            //     if( conf.moExtensionConfig.shopify_non_plus.casb.enable ==true && conf.moExtensionConfig.shopify_plus.enable ==true){
            //       chrome.runtime.sendMessage({action: "enableProxy"}, function(proxyres) {
            //       });
            //     }else if( conf.moExtensionConfig.shopify_non_plus.sso.enable ==true && conf.moExtensionConfig.shopify_non_plus.multi_staff.enable ==true){
            //       chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
            //       });
            //     }
            //   }else if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus[varAccessToken] != "default"){
            //     var input_wrapper = document.getElementsByClassName('next-input-wrapper polaris-uplift-input-wrapper')[0];
            //     input_wrapper.style.display='none';
            //     var continue_wrapper=document.getElementsByClassName('ui-button__text')[0];
            //     console.log("input wrapper",continue_wrapper.innerHTML); 
            //     continue_wrapper.innerHTML='Login with miniOrange';
            //     console.log("input wrapper",input_wrapper.style.display);

            //     //auto-fill email field if token is not default
            //     if(email_feild){
            //       email_feild.value="mrunal.dhakate@xecurify.com";
            //     }else{
            //       console.log("email field not found!");
            //     }
            //   }
            // });
              
              var pass_inputs=document.querySelectorAll('input[type="password"]');
              if (pass_inputs.length==1) {
                const passwordInput = pass_inputs[0];
                passwordInput.value = 'dwfuiqeAGIPQ32U9R132FJOJ592C@$';
              }
              const continueBtn = document.getElementsByName('commit')[0];
              continueBtn.addEventListener('click', observeDOM);
          } 
      });
    }
  });   
};


function observeDOM(){
  storage.get(["moExtensionConfig","session_exists"], function(conf){
    
    chrome.runtime.sendMessage({action: "checkIncognitoWindow"}, function(response) {
      if(response.isIncognitoWindow == true){
        varAccessToken="private_window_access_token";
      }else{
        varAccessToken="access_token";
      }
      if(conf.moExtensionConfig.shopify_non_plus[varAccessToken] != "default"){
        const observer = new MutationObserver(handleMutations);
        const config = { attributes: true,childList: true, subtree: true };
        observer.observe(document.body, config);
      }
    });  
  });
  
}


