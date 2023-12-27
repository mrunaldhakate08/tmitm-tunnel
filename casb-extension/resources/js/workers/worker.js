var storage = chrome.storage.local;
extensionConfig = {
    shopify_plus: {
        enable: false,
        access_token: "default"
    },
    shopify_non_plus: {
        casb: {
          enable: false,
        },
        sso: {
          enable: false,
        },
        multi_staff:{
          enable: false,
        },
        access_token: "default"
    },
    google:{
        enable:false,
        access_token:"default"
    },
    state:{
      selected_os: "default",
      organization_policy_config:{
        is_fetched: false,
        doamin: "default"
      },
      is_extension_enabled:false,
    }
}

chrome.runtime.onMessage.addListener(async function(request,sender,sendResponse){
    console.log("worker.js");
    if(request.action=="updateExtension"){
        console.log("updating extension config....");
        console.log("incoming config", request.data.config);
    }
});


function setOrganizationPolicy(){
    console.log("fetching organization policy....");
    storage.get("moExtensionConfig", async function (conf) {
        if(conf.moExtensionConfig){
           conf.moExtensionConfig.state.organization_policy_config.is_fetched = true;
           conf.moExtensionConfig.state.organization_policy_config.domain="google.com";
           storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
               console.log('Configuration saved...');
               console.log('Updated extension config:',conf.moExtensionConfig);
           });
        } 
       });
}
function setPolicy(attributeKey,value){
    console.log("setting policy...", attributeKey, value);
    var attrs = attributeKey.split('.');
    storage.get("moExtensionConfig", async function (conf) {
        if(conf.moExtensionConfig){
            if(attrs.length ==1){
                conf.moExtensionConfig[attrs[0]].enable = value
            }
            else if(attrs.length ==2){
                conf.moExtensionConfig[attrs[0]][attrs[1]].enable = value
            }
           storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
               console.log('Configuration saved...');
               console.log('Updated extension config:',conf.moExtensionConfig);
           });
        } 
       });
}

function setIsEnabled(extensionstate){
    console.log("switching power state",extensionstate);
    
    storage.get("moExtensionConfig", async function (conf) {
        if(conf.moExtensionConfig){
            conf.moExtensionConfig.state.is_extension_enabled=extensionstate;
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                console.log("Configuration Updated");
            });
        }
        console.log("conf",conf.moExtensionConfig);
    });
}

function resetConfig(){
    storage.set({ moExtensionConfig: extensionConfig }, () => {
        console.log("Configuration reset");
    });
}