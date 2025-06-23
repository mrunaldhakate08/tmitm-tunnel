const warning_msg="Please either select Shopify plus or Shopify Non-plus";
const configuration_saved_msg="Configuration saved successfully";
const configuration_msg="Please select your application Configuration";
const windows_msi_binary_url="https://reverse-proxy-resources.s3.us-east-1.amazonaws.com/authorities/miniorange-secure-trust-agent-v2.msi";
const unix_binary_url="https://reverse-proxy-resources.s3.us-east-1.amazonaws.com/authorities/miniorange-secure-trust-installer-v2.tar";

function setDefaultActiveTab() {
    const firstValidTab = Array.from(document.querySelectorAll('.menu li a')).find(a =>
        a.id !== 'mode-toggle' && !a.href.includes('faq.miniorange.com')
    );

    if (firstValidTab) {
        document.querySelectorAll('.menu li').forEach(li => li.classList.remove('active-tab'));
        firstValidTab.parentElement.classList.add('active-tab');

        const liWithTooltip = firstValidTab.parentElement;
        const tooltip = bootstrap.Tooltip.getInstance(liWithTooltip);
        
        if (tooltip) {
            setTimeout(() => {
                tooltip.hide();
            }, 200);
        }
    }
}


document.addEventListener('DOMContentLoaded', function() {
    // Elements
    const modeToggle = document.getElementById('mode-toggle');
    const modeIcon = document.getElementById('mode-icon');
    const screen3 = document.getElementById('screen-3');
    const screen4 = document.getElementById('screen-4');
    const screen5 = document.getElementById('screen-5');
    const screen6 = document.getElementById('screen-6');
    const powerStatus = document.getElementById('powerStatus');
    const enableText = document.getElementById('enable_application');
    const reset = document.getElementById('reset-settings-text');
    const ipText = document.getElementById('currentIP');
    const rightarrow = document.querySelector('.fa-solid');
    const reset_os = document.getElementById('reset-os');
    const yesbtn = document.getElementById('yes');
    const nobtn = document.getElementById('no');
    const resetyesbtn = document.getElementById('reset-yes');
    const resetnobtn = document.getElementById('reset-no');
    const secureicon = document.querySelector('.secure-icon')

    // Menu click handlers
    document.querySelectorAll('.menu li a').forEach(item => {
        item.addEventListener('click', function() {
            if (this.id === 'mode-toggle' || this.href.includes('faq.miniorange.com')) {
                return;
            }
            
            document.querySelectorAll('.menu li').forEach(li => {
                li.classList.remove('active-tab');
            });
    
            this.parentElement.classList.add('active-tab');
    
            const liWithTooltip = this.parentElement;
            const tooltip = bootstrap.Tooltip.getInstance(liWithTooltip);
            
            if (tooltip) {
                setTimeout(() => {
                    tooltip.hide();
                }, 200);
            }
        });
    });

    let isLightMode = true;

    // Load saved preference
    const darkModePref = localStorage.getItem('darkMode');
    if (darkModePref !== null) {
    isLightMode = darkModePref !== 'true';
     applyModeChanges();
    }
    
    modeToggle.addEventListener('click', function(e) {
        e.preventDefault();
        isLightMode = !isLightMode;
        localStorage.setItem('darkMode', (!isLightMode).toString());
        applyModeChanges();
    });

    
    function applyModeChanges() {
        modeIcon.src = isLightMode
            ? '/resources/images/dark_mode.png'
            : '/resources/images/light_mode.png';

            secureicon.src = isLightMode 
                ? '/resources/images/secure.png' 
                : '/resources/images/dark-secure.png'

        screen4.style.backgroundColor = isLightMode ? '' : '#263238';
        screen3.style.backgroundColor = isLightMode ? '' : '#263238';
        screen5.style.backgroundColor = isLightMode ? '' : '#263238';
        screen6.style.backgroundColor = isLightMode ? '' : '#263238';

        if (isLightMode) {
            screen3.classList.remove('dark_mode');
            screen4.classList.remove('dark_mode');
            screen5.classList.remove('dark_mode');
            screen6.classList.remove('dark_mode');
        } else {
            screen3.classList.add('dark_mode');
            screen4.classList.add('dark_mode');
            screen5.classList.add('dark_mode');
            screen6.classList.add('dark_mode');
        }

        const textColor = isLightMode ? 'black' : 'white';
        powerStatus.style.color = textColor;
        enableText.style.color = textColor;
        ipText.style.color = textColor;
        rightarrow.style.color = textColor;
        reset_os.style.color = textColor;
        yesbtn.style.color = textColor;
        nobtn.style.color = textColor;
        resetyesbtn.style.color = textColor;
        resetnobtn.style.color = textColor;
        reset.style.color = textColor;

        

        
    }

    setDefaultActiveTab();
});

(function () {

    //load extension configurations from the storage and load into the UI
    document.addEventListener("DOMContentLoaded", function () {
        let appConfigContainer = document.getElementById('mo-app-configuration-container');
        generateAppConfigurations(app_constants);

        setTimeout(() => {
            const appBlocks = Array.from(appConfigContainer.querySelectorAll('.mo-app-button'));
            appBlocks.sort((a, b) => {
              const labelA = a.getAttribute('data-label').toLowerCase();
              const labelB = b.getAttribute('data-label').toLowerCase();
              return labelA.localeCompare(labelB);
            });
            appConfigContainer.innerHTML = '';
            appBlocks.forEach(block => appConfigContainer.appendChild(block));
          }, 0);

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
        const tooltipTriggerList = document.querySelectorAll('[data-bs-toggle="tooltip"]');
        tooltipTriggerList.forEach(function (tooltipTriggerEl) {
          new bootstrap.Tooltip(tooltipTriggerEl);
        });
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
                    storage.get("moExtensionConfig", function (conf) {
                        if(conf.moExtensionConfig){
                           conf.moExtensionConfig.state.selected_os = "windows"
                           storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                           });
                        } 
                       });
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

         
         
        document.getElementById('app-config').addEventListener('click', function(){
            const app_config = document.querySelector('.app-config-tab');
            console.log("app-config : ",app_config)
            document.querySelectorAll('.menu li').forEach(li => {
                li.classList.remove('active-tab');
            });
            app_config.classList.add('active-tab');
            showScreen(4)
        })

        document.querySelector('.home').addEventListener('click', function(){
            setDefaultActiveTab()
            showScreen(3)
        })
        
        //hamburger controller
        document.querySelector(".contact").addEventListener("click", function () {
            window.open("https://proxy.miniorange.com/casb-extension/feedback", "_blank");
          });

        //shows application configuration screen and load saved policies from chrome extension storage 
        var appConfigureBtns = document.querySelectorAll('.app-config-link');
        appConfigureBtns.forEach(function(btn){
            btn.addEventListener('click', function (event) {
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
            document.getElementById('ham-menu').style.display = "block";
            hideOptionMenu();
            showScreen(3); 
        });

        
        //reselect os
        document.getElementById('app-reselect-link').addEventListener('click', function (event) {
            event.preventDefault();
            showScreen(5);
        });

        //reset all selected configurations
        document.getElementById('reset-settings').addEventListener('click', function (event) {
            resetConfig();
            event.preventDefault(); 
            showScreen(6);
        });
        
        //opens the child toggle dropdown in application configuration
        document.querySelectorAll('.settings-icon').forEach(function(setting){
            setting.addEventListener('click', function(){
                var sub_options = ((this.parentElement).parentElement).querySelector('.suboptions');
                if(window.getComputedStyle(sub_options).display == "flex"){
                    sub_options.style.display = "none";
                }else if(window.getComputedStyle(sub_options).display == "none"){
                    sub_options.style.display = "flex";
                }
            })
        });

        //handle back buttons
        document.querySelectorAll('.back-btn-link').forEach(function(btn){
            btn.addEventListener('click', function(){
                showScreen(3);
            });
        });

        document,this.getElementById('yes').addEventListener('click', function(){
            showScreen(1)
        })

        document.getElementById('no').addEventListener('click',function(){
            setDefaultActiveTab()
            showScreen(3)
        })

        document.getElementById('back-btn').addEventListener('click', function(){
            setDefaultActiveTab()
            showScreen(3)
        })

        document.getElementById('rest-back-btn').addEventListener('click', function(){
            setDefaultActiveTab()
            showScreen(3)
        })

        document.getElementById('reset-yes').addEventListener('click', function(){
            resetConfig()
            showScreen(1)
            isLightMode = true;
            localStorage.setItem('darkMode', 'false');
            applyModeChanges();
        })

        document.getElementById('reset-no').addEventListener('click', function(){
            setDefaultActiveTab()
            showScreen(3)
        })

        const warning_wrapper=document.getElementById('configure-app-warn-wrap');
        const success_msg_wrapper =document.getElementById('configure-app-success-wrap');
        const configure_app_wrapper = document.getElementById('configure-app-wrap');
        // handle toggle changes
        document.querySelectorAll('.custom-toggle[type="checkbox"]').forEach(function(toggle){
            toggle.addEventListener('change', function() {
                chrome.runtime.sendMessage({ action: 'resetMOAccessToken' });
                chrome.runtime.sendMessage({action:'disableProxy'})
                setTimeout(() => { success_msg_wrapper.style.display = "none",configure_app_wrapper.style.display='block'; }, 3000);
                var child_drop_down = (((this.parentElement).parentElement).parentElement.querySelector('.suboptions'));
                var attr = toggle.getAttribute('id');
                if(toggle.checked == true && child_drop_down ){
                    if(window.getComputedStyle(child_drop_down).display == "none"){
                        child_drop_down.style.display = "none";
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
                    }
                }

                if(attr == 'shopify_non_plus' && toggle.checked ==false){
                    disableShopifyNonPlusFeatures();
                }
                
                if(attr.includes('shopify_non_plus')){
                    
                    if(attr.includes('casb') && toggle.checked ==true){
                        if(document.getElementById('shopify_non_plus').checked != true ){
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
        var sidebar = document.getElementById("ham-menu")
        Object.keys(configscreens).forEach(function(screenindex){
            configscreens[screenindex].style.display = 'none';
        })
        var screen = document.getElementById('screen-'+index);
        if(screen){
            screen.style.display='flex';
        }
        if (index === 1) {
            if (sidebar) sidebar.style.display = 'none';
        } else {
            if (sidebar) sidebar.style.display = 'block';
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
            powerStatusText.innerHTML = 'Secure Channel is ON';
            getIpAddr();    
        } else {
            powerOnImage.style.display = 'none';
            powerOffImage.style.display = 'block';
            powerStatusText.innerHTML = 'Secure Channel is OFF';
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
        if (option.classList.contains('selected-option')) {
            option.classList.remove('selected-option');
          } else {
            options.forEach(function (opt) {
              opt.classList.remove('selected-option');
            });
            option.classList.add('selected-option');
          }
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
            
            if(conf.moExtensionConfig[attrs[0]] != undefined && conf.moExtensionConfig[attrs[0]].enable ==true){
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
    
        configSettings[attr]=toggle.checked;
    })
    configSettings['shopify_non_plus.sso_url']=document.getElementById('shopify_non_plus.sso_url').value;
    configurePolicy(configSettings);
}

//disable shopify non plus toggles
function disableShopifyNonPlusFeatures(){
    // document.getElementById('shopify_non_plus.sso').checked=false
    document.getElementById('shopify_non_plus.casb').checked=false
    
}

//Show warning text
function showWarning(){
    const warning_wrapper=document.getElementById('configure-app-warn-wrap');
    const success_msg_wrapper =document.getElementById('configure-app-success-wrap');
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
        currentIPText.innerHTML = 'Your IP: '+ data.ip;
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
                window.open(unix_binary_url);
            break;
            case 'macos':
                window.open(unix_binary_url);
            break;
            default:
            break;
        }
    })
}

function setOs(t){
    if(t.target.classList.contains('os-option')){  
        var os_type = t.target.getAttribute('data-os');
        storage.get("moExtensionConfig", function (conf) {
         if(conf.moExtensionConfig){
            conf.moExtensionConfig.state.selected_os = os_type
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
            });
         } 
        });
    }
}



function generateAppConfigurations(appConstants) {
    let appConfigContainer = document.getElementById('mo-app-configuration-container');
    for (const application in appConstants){
        console.log(appConstants[application])
        appConstants[application].app_configurations_settings?.forEach(app => {
            const appButtonDiv = document.createElement('div');
            appButtonDiv.setAttribute('data-label', app.label.toLowerCase());
            appButtonDiv.classList.add('mo-app-button', 'mo-app-base-inactive');
            const appImage = document.createElement('img');
            appImage.classList.add('custom-app-button-style');
            appImage.src = `/resources/images/${app.image_file_name}`;
            appImage.alt = app.label;
            appImage.classList.add('ms-3');
            appImage.width =54;
            appImage.height = 54;
            // appImage.style.backgroundColor = '#4C565B';        

            const appTextDiv = document.createElement('div');
            appTextDiv.classList.add('d-flex');

            const appText = createAppTextDiv(app.label);
            
            let optionDiv;
            if(app.type == "toggle")
                optionDiv = createToggleDiv(app.id, !!app.additional_app_configurations)
            if(app.type == "textbox")
                optionDiv = createTextboxDiv(app.label, app.id)


            let configSettingDiv;
            let subOptionsDiv;
            if(app.additional_app_configurations){
                appText.classList.add('parent-toggle');
                configSettingDiv = document.createElement('div');
                configSettingDiv.classList.add('settings-icon');
                
                const settingIcon = document.createElement('img');
                settingIcon.src = '/resources/images/setting-logo.png';
                settingIcon.alt = 'Settings';
                settingIcon.width = 20;
                settingIcon.height = 20;
                configSettingDiv.appendChild(settingIcon);

                subOptionsDiv = document.createElement('div');
                subOptionsDiv.classList.add('px-4','pb-1','suboptions');
                
                app.additional_app_configurations.forEach(app_additional_options => {
                    const subOptionTextDiv = document.createElement('div');
                    subOptionTextDiv.classList.add('d-flex','pt-1');
            
                    const additionalOptionDiv = createAppTextDiv(app_additional_options.label);

                    let additionalOptionType;
                    if(app_additional_options.type == "toggle")
                        additionalOptionType = createToggleDiv(`${app.id}.${app_additional_options.id}`,false, true);
                    if(app_additional_options.type == "textbox")
                        additionalOptionType = createTextboxDiv(app_additional_options.label,`${app.id}.${app_additional_options.id}`)
                    
                    subOptionTextDiv.appendChild(additionalOptionDiv);
                    subOptionTextDiv.appendChild(additionalOptionType);

                    subOptionsDiv.appendChild(subOptionTextDiv);
                });
            }
    
            // Append text and toggle to appTextDiv
            appTextDiv.appendChild(appText);

            if(configSettingDiv)
                appTextDiv.appendChild(configSettingDiv);

            appTextDiv.appendChild(optionDiv);
    
            // Append image and appTextDiv to appButtonDiv
            appButtonDiv.appendChild(appImage);
            appButtonDiv.appendChild(appTextDiv);
            
            appConfigContainer.appendChild(appButtonDiv);

            if(subOptionsDiv){
                appButtonDiv.appendChild(subOptionsDiv);
            }
        });
    }



    function createAppTextDiv(applabel){
        const appTextDiv = document.createElement('div');
        appTextDiv.classList.add('mo-app-text', 'ms-2', 'mt-5');

        if(applabel == 'CASB Solution'){
            appTextDiv.classList.add('mo-app-text-casb');
        }

        appTextDiv.innerText = applabel;

        return appTextDiv;
    }


    function createToggleDiv(elementId, isParentElement=false, isChildElement=false){

        const toggleDiv = document.createElement('div');
        toggleDiv.classList.add('toggle-switch', 'form-check', 'form-switch','mt');

        const toggleInput = document.createElement('input');
        toggleInput.type = 'checkbox';
        toggleInput.classList.add('form-check-input', 'custom-toggle');
        toggleInput.id = elementId;
        
        if(isParentElement){
            toggleInput.classList.add('parent');
        }
        if(isChildElement){
            toggleInput.classList.add('child-option');
        }
        
        const toggleLabel = document.createElement('label');
        toggleLabel.classList.add('form-check-label');
        toggleLabel.htmlFor = elementId;

        toggleDiv.appendChild(toggleInput);
        toggleDiv.appendChild(toggleLabel);

        return toggleDiv;
    }

    function createTextboxDiv(label, elementId){
        const txtboxDiv = document.createElement('div');
        txtboxDiv.classList.add('input-group','custom-input');

        const txtboxInput = document.createElement('input');
        txtboxInput.type='text';
        txtboxInput.placeholder=`Enter SSO URL${label} Here...`;
        txtboxInput.id= elementId;
        txtboxInput.classList.add('form-control');

        txtboxDiv.appendChild(txtboxInput);

        return txtboxDiv;
    }    



    document.getElementById('search-input').addEventListener('input', function () {
        const searchTerm = this.value.toLowerCase();
        const appBlocks = document.querySelectorAll('#mo-app-configuration-container .mo-app-button');
         
        appBlocks.forEach(block => {
          const label = block.getAttribute('data-label');
          if (label.includes(searchTerm)) {
            block.style.display = 'flex';
          } else {
            block.style.display = 'none';
          }
        });
      });
  }