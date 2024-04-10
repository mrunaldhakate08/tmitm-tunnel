const warning_msg="Please either select Shopify plus or Shopify Non-plus";
const configuration_saved_msg="Configuration saved successfully";
const configuration_msg="Please select your application Configuration";
const windows_msi_binary_url="https://reverse-proxy-resources.s3.amazonaws.com/images/miniorange-secure-trust-agent.msi";
const macos_binary_url="https://reverse-proxy-resources.s3.amazonaws.com/images/miniorange-cert-installer.zip";

(function () {

    //load extension configurations from the storage and load into the UI
    document.addEventListener("DOMContentLoaded", function () {
        storage.get("moExtensionConfig", async function (conf) {
            if(conf.moExtensionConfig){
                if(conf.moExtensionConfig.state.selected_os != "default" &&  conf.moExtensionConfig.state.organization_policy_config.is_fetched == "default"){
                    // showScreen(2);
                    //temp change to skip fetch organization policy screen
                    showScreen(3);
                }
                if(conf.moExtensionConfig.state.selected_os != "default" && conf.moExtensionConfig.state.organization_policy_config.is_fetched != "default"){
                    showScreen(3);
                }
                LoadPolicyConfig();
                if(conf.moExtensionConfig.state.is_extension_enabled == true){
                    setExtensionStatus(true);
                }else{
                    setExtensionStatus(false);
                }
                if((conf.moExtensionConfig.state.organization_policy_config.domain != "default")){
                    (document.getElementById('domain-input')).value = conf.moExtensionConfig.state.organization_policy_config.domain;
                } 
                if(conf.moExtensionConfig.state.selected_os !=="default"){
                    //handle back buttons
                    document.querySelectorAll('.back-btn-link').forEach(function(btn){
                        btn.style.display='block'
                    });
                } 
            }
        });
    });
    
    
    document.addEventListener('DOMContentLoaded', function (event) {
        var nxtbtns = document.querySelectorAll('.next-btn');
        nxtbtns.forEach(function(btn) {
            btn.addEventListener('click', function(event) {
                var cindex = event.target.getAttribute('index');
                cindex = parseInt(cindex, 10);
                
                //set organization_policy_config.is_fetched key
                // if(cindex ==2){
                //     storage.get("moExtensionConfig", async function (conf) {
                //         if(conf.moExtensionConfig && conf.moExtensionConfig.state.organization_policy_config.is_fetched != true){
                //            conf.moExtensionConfig.state.organization_policy_config.is_fetched = false
                //            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                //            });
                //         } 
                //        });
                // }
                //temp change to skip fetching organization policy screen
                if(cindex == 1){
                    getBinary();
                    showScreen(cindex + 2);
                }
                else{
                    showScreen(cindex + 1);
                }
                
          });
        });

        document.getElementById('power-id').addEventListener('click', togglePower);
        
        document.getElementById('os-selector').addEventListener('click',setOs);
        document.querySelectorAll('.os-selector-div').forEach(function(osDiv){
            osDiv.addEventListener('click',setOs);
        })


        
        //hamburger controller
        document.getElementById('ham-menus').addEventListener('click', function (event) {
            toggleOptionsMenu();
            // options.style.display = (options.style.display === 'block') ? 'none' : 'block';
            // hamCloseButton.style.display = options.style.display === 'block' ? 'block' : 'none';

        });

        //shows application configuration screen and load saved policies from chrome extension storage 
        var appConfigureBtns = document.querySelectorAll('.app-config-link');
        appConfigureBtns.forEach(function(btn){
            btn.addEventListener('click', function (event) {
                console.log("app-configuration")
                event.preventDefault();
                LoadPolicyConfig(); 
                showScreen(4); 
            })
        })
        //hide fetch organisation policy screen
        // document.getElementById('app-fetch-link').addEventListener('click', function (event) {
        //     event.preventDefault(); 
        //     showScreen(2); 
        // });

        //back button on application configurations screen, on click save all selected configurations in chrome extension storage
        document.getElementById('app-back-link').addEventListener('click', function (event) {
            setPolicyConfig();
            showScreen(3); 
        });

        document.getElementById('reload-ip').addEventListener('click', function (event) {
            event.preventDefault();
            getIpAddr();
        });

        document.getElementById('save-conf-link').addEventListener('click', function (event) {
            setPolicyConfig();
            document.getElementById('ham-menu').style.display = "none";
            hideOptionMenu();
            showScreen(3); 
        });


        //reselect os
        document.getElementById('app-reselect-link').addEventListener('click', function (event) {
            event.preventDefault();
            showScreen(1); 
            document.querySelectorAll('.back-btn-link').forEach(function(btn){
                btn.style.display='block';
            });
        });

        //reset all selected configurations
        document.getElementById('reset-settings').addEventListener('click', function (event) {
            resetConfig();
            document.getElementById('ham-menu').style.display = "none";
            hideOptionMenu();
            event.preventDefault(); 
            showScreen(1);
            //handle back buttons
            document.querySelectorAll('.back-btn-link').forEach(function(btn){
                btn.style.display='none';
            });
        });
        
        //opens the child toggle dropdown in application configuration
        document.querySelectorAll('.settings-icon').forEach(function(setting){
            setting.addEventListener('click', function(){
                var sub_options = ((this.parentElement).parentElement).querySelector('.suboptions');
                if(window.getComputedStyle(sub_options).display == "block"){
                    sub_options.style.display = "none";
                }else if(window.getComputedStyle(sub_options).display == "none"){
                    sub_options.style.display = "block";
                }
            })
        });

        //handle back buttons
        document.querySelectorAll('.back-btn-link').forEach(function(btn){
            btn.addEventListener('click', function(){
                showScreen(3);
            });
        });

        //fetches organization policy from proxy server
        document.getElementById('fetchPolicy').addEventListener('click', function(){
            // fetchOrganizationPolicy();
        });

        const warning_wrapper=document.getElementById('configure-app-warn-wrap');
        const success_msg_wrapper =document.getElementById('configure-app-success-wrap');
        const configure_app_wrapper = document.getElementById('configure-app-wrap');
        // handle toggle changes
        document.querySelectorAll('.custom-toggle[type="checkbox"]').forEach(function(toggle){
            toggle.addEventListener('change', function() {
                chrome.runtime.sendMessage({ action: 'resetMOAccessToken' });
                chrome.runtime.sendMessage({action:'disableProxy'})
                success_msg_wrapper.style.display='block';
                configure_app_wrapper.style.display='none';
                setTimeout(() => { success_msg_wrapper.style.display = "none",configure_app_wrapper.style.display='block'; }, 3000);
                var child_drop_down = (((this.parentElement).parentElement).parentElement.querySelector('.suboptions'));
                var attr = toggle.getAttribute('id');
                if(toggle.checked == true && child_drop_down ){
                    if(window.getComputedStyle(child_drop_down).display == "none"){
                        child_drop_down.style.display = "block";
                    }
                }

                //this will handle auto enable/disable for the parent toggle for the child toggle
                if(this.classList.contains('child-option')){
                    var childToggleId = this.getAttribute('id');
                    if((childToggleId.split('.')).length>0){
                        parentToggle = document.getElementById(childToggleId.split('.')[0])
                        if(this.checked ==  true){
                            parentToggle.checked =  true;
                        } 
                        // else{
                        //     var suboptionsToggles = (((this.parentElement).parentElement).parentElement).querySelectorAll('.custom-toggle[type="checkbox"]');
                        //     var pstate =  false;
                        //     if(suboptionsToggles){
                        //         suboptionsToggles.forEach(function(ctoggle){
                        //         pstate = pstate || ctoggle.checked;
                        //         })
                        //         if(pstate == false){
                        //             parentToggle.checked = false;
                        //         }
                        //     }
                        // }
                    }
                }

                //handle shopify plus, shopify non-plus -> sso multi-staff rule
                // if(attr == 'shopify_non_plus' && toggle.checked ==true){
                //     document.getElementById('shopify_non_plus.sso').checked=true
                // }
                if(attr == 'shopify_non_plus' && toggle.checked ==false){
                    disableShopifyNonPlusFeatures();
                }
                
                if(attr.includes('shopify_non_plus')){
                    if(attr.includes('sso')){
                        if(document.getElementById('shopify_non_plus.multi_staff').checked == true){
                                document.getElementById('shopify_non_plus.multi_staff').checked = false;
                        }
                    }
                    // if(attr.includes('multi_staff')){
                    //     if(document.getElementById('shopify_non_plus.sso').checked == true){
                    //             document.getElementById('shopify_non_plus.sso').checked = false
                    //     }
                    // }
                    // if(attr.includes('multi_staff') || attr.includes('sso')){
                    //     if(toggle.checked == false && document.getElementById('shopify_non_plus.casb').checked == true){
                    //         document.getElementById('shopify_non_plus.casb').checked = false
                    //         document.getElementById('shopify_non_plus').checked = false
                    //     }
                    // }
                    if(attr.includes('casb') && toggle.checked ==true){
                        if(document.getElementById('shopify_non_plus').checked != true && document.getElementById('shopify_non_plus.multi_staff').checked != true){
                            document.getElementById('shopify_non_plus').checked = true
                        }
                    }
                    if(document.getElementById('shopify_plus').checked == true){
                        document.getElementById('shopify_plus').checked = false;
                        showWarning();
                    } 
                }

                if(attr.includes('shopify_plus')){
                    if(document.getElementById('shopify_non_plus').checked == true){
                        document.getElementById('shopify_non_plus').checked = false;
                        disableShopifyNonPlusFeatures();
                        showWarning();
                    }
                }
          });
        })

    });
    
    //show screens for next button
    function showScreen(index){
        var configscreens = document.getElementsByClassName("configurations");
        Object.keys(configscreens).forEach(function(screenindex){
            configscreens[screenindex].style.display = 'none';
        })
        var screen = document.getElementById('screen-'+index);
        if(screen){
            screen.style.display='block';
        }
        if(index ===3){
            getIpAddr();
        }
    }

    //toggle extension activation status
    function togglePower() {
        if((document.querySelector('.power-on').style.display == "block")){
            setExtensionStatus(false);    
        }else{
            setExtensionStatus(true);
        }
    }

    //set extension activation status
    function setExtensionStatus(state){
        var powerButton = document.getElementById('power-id');
        var powerOnImage = document.querySelector('.power-on');
        var powerOffImage = document.querySelector('.power-off');
        var powerStatusText = document.getElementById('powerStatus');
        var currentIPText = document.getElementById('currentIP');
        if (state) {
            powerOnImage.style.display = 'block';
            powerOffImage.style.display = 'none';
            powerStatusText.innerHTML = 'Click to turn <b>Off</b> channel';
            getIpAddr();    
        } else {
            powerOnImage.style.display = 'none';
            powerOffImage.style.display = 'block';
            powerStatusText.innerHTML = 'Click to turn <b>On</b> secure channel';
            getIpAddr();
        }
        setIsEnabled(state);   
    }
})();

//highlight selected option
document.addEventListener("DOMContentLoaded", function () {
    var options = document.querySelectorAll('.option');

    options.forEach(function (option) {
      option.addEventListener('click', function () {
        // Remove the 'selected-option' class from all options
        options.forEach(function (opt) {
          opt.classList.remove('selected-option');
        });

        // Add the 'selected-option' class to the clicked option
        option.classList.add('selected-option');
      });
    });
  });

//load policy configurations from chrome storage
function LoadPolicyConfig(){
    storage.get("moExtensionConfig", async function (conf) {
        if(conf.moExtensionConfig){
        console.log("moExtensionConfig",conf.moExtensionConfig)
        document.querySelectorAll('.custom-toggle[type="checkbox"]').forEach(function(toggle){
        var attr = toggle.getAttribute('id');
        var attrs = attr.split('.');
        if(attrs.length ==1){
            
            // Map shopify_non_plus.sso key in extension to shopify_non_plus_checkbox
            if(attrs[0]=="shopify_non_plus" && conf.moExtensionConfig[attrs[0]]["sso"] != undefined){
                toggle.checked = conf.moExtensionConfig[attrs[0]]["sso"].enable
            }
            if(conf.moExtensionConfig[attrs[0]] != undefined && conf.moExtensionConfig[attrs[0]].enable ==true){
                console.log("adding toggle check", toggle.checked, toggle)
                toggle.checked =true;
            }
        }
        else if(attrs.length ==2){
            var parenttoggle = document.getElementById(attrs[0]);
            toggle.checked=false;
            if(conf.moExtensionConfig[attrs[0]][attrs[1]] != undefined && conf.moExtensionConfig[attrs[0]][attrs[1]].enable ==true){
                parenttoggle.checked = true;
                toggle.checked =true;
            }
        }
        })
        document.getElementById('shopify_non_plus.sso_url').value = conf.moExtensionConfig.shopify_non_plus.sso_url;
        }
    })
}

//set policy configurations in chrome storage
function setPolicyConfig(){
    var configSettings={}
    document.querySelectorAll('.custom-toggle[type="checkbox"]').forEach(function(toggle){
        var attr = toggle.getAttribute('id');
        
        // Map enabling shopify_non_plus to shopify_non_plus.sso checkbox
        if(attr === "shopify_non_plus"){
            attr = "shopify_non_plus.sso"
        }
        configSettings[attr]=toggle.checked;
        console.log("setting policy config",configSettings);
    })
    configSettings['shopify_non_plus.sso_url']=document.getElementById('shopify_non_plus.sso_url').value;
    configurePolicy(configSettings);
}

//disable shopify non plus toggles
function disableShopifyNonPlusFeatures(){
    // document.getElementById('shopify_non_plus.sso').checked=false
    document.getElementById('shopify_non_plus.casb').checked=false
    document.getElementById('shopify_non_plus.multi_staff').checked=false
}

//Show warning text
function showWarning(){
    const warning_wrapper=document.getElementById('configure-app-warn-wrap');
    const success_msg_wrapper =document.getElementById('configure-app-success-wrap');
    const configure_app_wrapper = document.getElementById('configure-app-wrap');
    configure_app_wrapper.style.display = "none";
    success_msg_wrapper.style.display = "none";
    warning_wrapper.style.display = "block";
    setTimeout(() => { warning_wrapper.style.display = "none", success_msg_wrapper.style.display = "block"; }, 3000)
    setTimeout(() => { success_msg_wrapper.style.display = "none", configure_app_wrapper.style.display = "block"; }, 6000)
}

//get Current IP address dynamically
function getIpAddr(){
    fetch('https://api.ipify.org?format=json')
    .then(response => response.json())
    .then(data => {
      const ipAddress = data.ip || 'Not available';
      var currentIPText = document.getElementById('currentIP');
      if(currentIPText !=undefined){
        currentIPText.innerHTML = 'Current IP: '+ data.ip;
      }
    })
}

//redirect user to download the cert installer binary
function getBinary(){
    storage.get("moExtensionConfig", function (conf) {
        var os_type = conf.moExtensionConfig.state.selected_os;
        switch (os_type) {
            case 'windows':
                window.open(windows_msi_binary_url);
            break;
            case 'linux':
                window.open(macos_binary_url);
            break;
            case 'macos':
                window.open(macos_binary_url);
            break;
            default:
            break;
        }
    })
}

function setOs(t){
    if(t.target.classList.contains('os-option')){
        var os_type = t.target.getAttribute('data-os');
        console.log('os_type',os_type)
        var nextbtn =this.querySelector('.next-btn');
        if (nextbtn && nextbtn.hasAttribute('disabled')) {
            nextbtn.removeAttribute('disabled');
          }
        storage.get("moExtensionConfig", function (conf) {
         if(conf.moExtensionConfig){
            conf.moExtensionConfig.state.selected_os = os_type
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
            });
         } 
        });
    }
}

//handle hamburger option screen
function toggleOptionsMenu(){
    let options = document.getElementById('ham-menu');
    let hamCloseButton = document.getElementById('close-menu');
    let hamOpenButton = document.getElementById('open-menu');
    console.log('options.style.display',options.style.display);
    if(options.style.display === 'block'){
        options.style.display = 'none';
        hamCloseButton.style.display = 'none';
        hamOpenButton.style.display = 'block';
    }else{
        options.style.display = 'block';
        hamCloseButton.style.display = 'block';
        hamOpenButton.style.display = 'none';
    }
}
 
//hide hamburger option menu 
function hideOptionMenu(){
    document.getElementById('close-menu').style.display = 'none';
    document.getElementById('open-menu').style.display = 'block';

} 