(function () {

    const s3_uri="< S3_URL_FOR_CERT_INSTALLER_BINARY>" 

    document.addEventListener("DOMContentLoaded", function () {
        storage.get("moExtensionConfig", async function (conf) {
            if(conf.moExtensionConfig){
                if(conf.moExtensionConfig.state.selected_os != "default" &&  conf.moExtensionConfig.state.organization_policy_config.is_fetched == "default"){
                    showScreen(2);
                }
                if(conf.moExtensionConfig.state.selected_os != "default" && conf.moExtensionConfig.state.organization_policy_config.is_fetched != "default"){
                    showScreen(3);
                }
                document.querySelectorAll('.custom-toggle[type="checkbox"]').forEach(function(toggle){
                    var attr = toggle.getAttribute('id');
                    var attrs = attr.split('.');
                    if(attrs.length ==1){
                        if(conf.moExtensionConfig[attrs[0]] != undefined && conf.moExtensionConfig[attrs[0]].enable ==true){
                            toggle.checked =true;
                        }
                    }
                    else if(attrs.length ==2){
                        if(conf.moExtensionConfig[attrs[0]][attrs[1]] != undefined && conf.moExtensionConfig[attrs[0]][attrs[1]].enable ==true){
                            var parenttoggle = document.getElementById(attrs[0]);
                            parenttoggle.checked = true;
                            toggle.checked =true;
                        }
                    }
                })
                if(conf.moExtensionConfig.state.is_extension_enabled == true){
                    setPower(true);
                }else{
                    setPower(false);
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
                if(cindex ==2){
                    storage.get("moExtensionConfig", async function (conf) {
                        if(conf.moExtensionConfig && conf.moExtensionConfig.state.organization_policy_config.is_fetched != true){
                           conf.moExtensionConfig.state.organization_policy_config.is_fetched = false
                           storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                           });
                        } 
                       });
                }
                showScreen(cindex + 1);
          });
        });

        document.getElementById('power-id').addEventListener('click', togglePower);
        
        document.getElementById('os-selector').addEventListener('click',function(t){
            if(t.target.classList.contains('os-option')){
                var os_type = t.target.getAttribute('data-os');
                console.log("os_type",os_type);
                var nextbtn =this.querySelector('.next-btn');
                nextbtn.removeAttribute('disabled');
                storage.get("moExtensionConfig", async function (conf) {
                 if(conf.moExtensionConfig){
                    conf.moExtensionConfig.state.selected_os = os_type
                    storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                        console.log('Configuration saved...');
                        console.log('Updated extension config:',conf.moExtensionConfig);
                    });
                 } 
                });
                window.open(s3_uri+'/'+os_type);
            }
        });

        

        document.getElementById('ham-menus').addEventListener('click', function (event) {
            let options = document.getElementById('ham-menu');
            options.style.display = (options.style.display === 'block') ? 'none' : 'block';
        });

        document.getElementById('app-config-link').addEventListener('click', function (event) {
            event.preventDefault(); 
            showScreen(4); 
        });

        document.getElementById('app-fetch-link').addEventListener('click', function (event) {
            event.preventDefault(); 
            showScreen(2); 
        });

        document.getElementById('app-back-link').addEventListener('click', function (event) {
            event.preventDefault(); 
            showScreen(3); 
        });

        document.getElementById('app-reselect-link').addEventListener('click', function (event) {
            event.preventDefault(); 
            showScreen(1); 
        });

        document.getElementById('reset-settings').addEventListener('click', function (event) {
            resetConfig();
            event.preventDefault(); 
            showScreen(1); 
        });
        
        document.querySelectorAll('.settings-icon').forEach(function(setting){
            setting.addEventListener('click', function(){
                var sub_options = ((this.parentElement).parentElement).querySelector('.suboptions');
                console.log("sub_options", ((this.parentElement).parentElement))
                if(window.getComputedStyle(sub_options).display == "block"){
                    sub_options.style.display = "none";
                }else if(window.getComputedStyle(sub_options).display == "none"){
                    sub_options.style.display = "block";
                }
            })
        });



        document.getElementById('fetchPolicy').addEventListener('click', fetchOrganizationPolicy);


        // handle toggle changes
        document.querySelectorAll('.custom-toggle[type="checkbox"]').forEach(function(toggle){
            toggle.addEventListener('change', function() {
                var child_drop_down = (((this.parentElement).parentElement).parentElement.querySelector('.suboptions'));
                var attr = toggle.getAttribute('id');
                if(toggle.checked == true && child_drop_down ){
                    if(window.getComputedStyle(child_drop_down).display == "none"){
                        child_drop_down.style.display = "block";
                    }
                }
                if(this.classList.contains('child-option')){
                    var childToggleId = this.getAttribute('id');
                    if((childToggleId.split('.')).length>0){
                        parentToggle = document.getElementById(childToggleId.split('.')[0])
                        if(this.checked ==  true){
                            parentToggle.checked =  true;
                        }else{
                            var suboptionsToggles = (((this.parentElement).parentElement).parentElement).querySelectorAll('.custom-toggle[type="checkbox"]');
                            var pstate =  false;
                            if(suboptionsToggles){
                                suboptionsToggles.forEach(function(ctoggle){
                                pstate = pstate || ctoggle.checked;
                                })
                                if(pstate == false){
                                    parentToggle.checked = false;
                                }
                            }
                        }
                    } 
                }
                if(attr == 'shopify_non_plus' && toggle.checked ==true){
                    document.getElementById('shopify_non_plus.sso').checked=true
                    document.getElementById('shopify_non_plus.casb').checked=true
                }
                if(attr == 'shopify_non_plus' && toggle.checked ==false){
                    document.getElementById('shopify_non_plus.sso').checked=false
                    document.getElementById('shopify_non_plus.casb').checked=false
                }

                if(document.getElementById('shopify_non_plus.sso').checked == true){
                    document.getElementById('shopify_non_plus.multi_staff').setAttribute('disabled', true);
                }else{
                    document.getElementById('shopify_non_plus.multi_staff').removeAttribute('disabled');
                }

                if(document.getElementById('shopify_non_plus.multi_staff').checked == true){
                    document.getElementById('shopify_non_plus.sso').setAttribute('disabled', true);
                }else{
                    document.getElementById('shopify_non_plus.sso').removeAttribute('disabled');
                }
                setPolicy(attr,toggle.checked)
          });
        })

        const navBar = document.getElementById('ham-menus');
        navBar.addEventListener('click', function (e) {
        });
    });
    

    function showScreen(index){
        var configscreens = document.getElementsByClassName("configurations");
        Object.keys(configscreens).forEach(function(screenindex){
            configscreens[screenindex].style.display = 'none';
        })
        var screen = document.getElementById('screen-'+index);
        if(screen){
            screen.style.display='block';
        }
    }

    function fetchOrganizationPolicy(){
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

    var powerState = false; // Initial state is "power-off"

    function togglePower() {
        if((document.querySelector('.power-on').style.display == "block")){
            setPower(false);    
        }else{
            setPower(true);
        }
    }

    function setPower(state){
        var powerButton = document.getElementById('power-id');
        var powerOnImage = document.querySelector('.power-on');
        var powerOffImage = document.querySelector('.power-off');
        var powerStatusText = document.getElementById('powerStatus');
        var currentIPText = document.getElementById('currentIP');
        if (state) {
            powerOnImage.style.display = 'block';
            powerOffImage.style.display = 'none';
            powerStatusText.innerHTML = 'Click to turn <b>Off</b> channel';
                currentIPText.innerHTML = 'Current IP: 37.012.0.12'; 
        } else {
            powerOnImage.style.display = 'none';
            powerOffImage.style.display = 'block';
            powerStatusText.innerHTML = 'Click to turn <b>On</b> secure channel';
            currentIPText.innerHTML = 'Current IP: 27.212.5.102';
        }
        setIsEnabled(state);   
    }
})();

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
