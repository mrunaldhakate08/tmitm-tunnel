const app_constants = {
    atlassian:{
        app_name:"Atlassian",
        mo_proxy_token_name :"MOPROXYTOKEN-ATLASSIAN",
        mo_proxy_cookie_domain:"atlassian.com",
        app_session_cookies:[
            {
                domain:"id.atlassian.com",
                cookies:["cloud.session.token"]
            }
        ],
        app_session_cookie_domain:"id.atlassian.com",
        mo_uuid_cookie_name:"MOUUID-ATLASSIAN",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/callback/login",
        app_logout_endpoint:"/logout",
        post_logout_redirect_url:"https://id.atlassian.com/login",
        app_domainlist:"*atlassian.com|*atlassian.net|*us-east-1.prod.public.atl-paas.net|*prod.atl-paas.net|*media.atlassian.com|*services.atlassian.com|*cloudfront.net|*prod-east.frontend.public.atl-paas.net",
        default_listener:true,
        app_configurations_settings:[
            {
                id: "atlassian",
                label:"Atlassian",
                type:"toggle",
                image_file_name:"atlassian-logo.webp"
            }
        ]
    },
    shopify:{
        app_name:"Shopify",
        mo_proxy_token_name :"MOPROXYTOKEN-SHOPIFY",
        mo_proxy_cookie_domain:"shopify.com",
        app_session_cookies:[
            "_identity_session",
            "MOPROXYTOKEN-SHOPIFY-INLINE",
            "koa.sid"
        ],
        app_session_cookie_domain:"shopify.com",
        mo_scap_email_cookie_name:"MO_EMAIL",
        app_login_endpoint:"/login?rid=",
        app_logout_endpoint:"/logout",
        post_logout_redirect_url:"https://accounts.shopify.com/login",
        app_domainlist:"*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|*admin.shopify.com/login*|*shopifyapps.com|*shopifysvc.com",
        default_listener:false,
        app_configurations_settings:[
            {
                id:"shopify_non_plus",
                label:"Shopify Non Plus",
                type:"toggle",
                image_file_name:"shopify.png",
                additional_app_configurations:[
                    {
                        id:"multi_staff",
                        label:"Multi Staff",
                        type:"toggle"
                    },
                    {
                        id:"casb",
                        label:"CASB",
                        type:"toggle"
                    },
                    {
                        id:"sso_url",
                        label:"SSO URL",
                        type:"textbox"
                    }
                ]
            },
            {
                id:"shopify_plus",
                label:"Shopify Plus",
                type:"toggle",
                image_file_name:"shopify-plus.png"
            }
        ],
        cf_cookie_config: {
            cf_clearance_cookie_name: "cf_clearance",
            cf_clearance_cookie_domain: "shopify.com",
            cf_clearance_cookie_value: "default",
            cf_cookie_expiry_to_set: "default"
        }
    },
    office365:{
        app_name:"Office365",
        mo_proxy_token_name :"MOPROXYTOKEN-OFFICE365",
        mo_proxy_cookie_domain:"login.microsoftonline.com",
        app_session_cookies:[
            {
                domain:"microsoft",
                cookies:"OhpAuth"
            },
            {
                domain:"microsoft.com",
                cookies:"ESTSAUTHPERSISTENT"
            },
            {
                domain:"sharepoint.com",
                cookies:"FedAuth"
            },
            {
                domain:"office.com",
                cookies:"OpenIdConnect.token.v1"
            }
        ],
        app_session_cookie_domain:"microsoft.com",
        mo_scap_email_cookie_name:"MO_EMAIL",
        app_login_endpoint:"/login.srf",
        app_logout_endpoint:"/logout",
        post_logout_redirect_url:"https://www.office.com",
        app_domainlist:"*outlookmobile.com|*acompli.net|*virtualearth.net|*microsoft.com|*msocdn.com|*onmicrosoft.com|*sharepointonline.com|*office365.com|*aadrm.com|*azurerms.com|*informationprotection.azure.com|*portal.cloudappsecurity.com|*aria.microsoft.com|*events.data.microsoft.com|*o365weve.com|*protection.office.com|*security.microsoft.com|*hip.live.com|*microsoftonline-p.com|*microsoftonline.com|*msauth.net|*msauthimages.net|*msecnd.net|*msftauth.net|*msftauthimages.net|*phonefactor.net|*auth.microsoft.com|*msftidentity.com|*msidentity.com|*svc.ms|*officeapps.live.com|*online.office.com|*office.net|*onenote.com|*microsoft.com|*cdn.onenote.net|*sharepointonline.com|*search.production.apac.trafficmanager.net|*search.production.emea.trafficmanager.net|*search.production.us.trafficmanager.net|*wns.windows.com|*sharepoint.com|*users.storage.live.com|*keydelivery.mediaservices.windows.net|*streaming.mediaservices.windows.net|*outlook.com|*protection.outlook.com|*mail.protection.outlook.com|*mx.microsoft|*lync.com|*teams.cloud.microsoft|*teams.microsoft.com|*appex-rf.msn.com|*appex.bing.com|*yammer.com|*yammerusercontent.com|*assets-yammer.com|*entrust.net|*geotrust.com|*omniroot.com|*public-trust.com|*symcb.com|*symcd.com|*verisign.com|*verisign.net|*skype.com|*office.com|*microsoftusercontent.com|*azure-apim.net|*flow.microsoft.com|*powerapps.com|*powerautomate.com|*activity.windows.com|*cortana.ai|*cloud.microsoft|*static.microsoft|*usercontent.microsoft|*live.comautodiscover.|*onmicrosoft.comaka.ms|*windows.comjoin.secure.skypeassets.com|*azureedge.net|*onedrive.com|*sfx.ms|*akamaihd.net|*aspnetcdn.com|*live.net|*activedirectory.windowsazure.com|*accesscontrol.windows.net|*microsoftazuread-sso.com|*login.microsoftonline.com|*microsoftonline-p.net|*windows.net|*microsoftonline-p.com|*oaspapps.com|*firstpartyapps.oaspapps.com.akadns.net|*firstpartyapps.oaspapps.com|*azure.net|*onestore.ms|*gfx.ms|*support.microsoft.com|*msocdn.com|*hosting.portal.azure.net|*services.visualstudio.comstaffhub.ms|*officeredir.microsoft.com|*office.microsoft.com|*sls.microsoft.com|*microsoft.com.edgesuite.net|*bing.net|*msedge.net|*mm.bing.net|*bing.com|*windows-ppe.net|*acompli.com|*docs.live.net|*getmicrosoftkey.com|*outlook.com|*microsoft365.com|*sway-cdn.com|*sway-extensions.com|sway.com|*sway.com|*identrust.com|*digicert.com|*globalsign.com|*msocsp.com|*globalsign.net|*live.com|*microsoft.net|*azure.com|*windowsazure.com|*activedirectory.windowsazure.com|*trouter.teams.microsoft.com|1drv.ms|*powerplatform.com|*microsoftcloud.com|*kaiza.la",
        default_listener:true,
        app_configurations_settings:[
            {
                id:"office365",
                label:"Office 365",
                type:"toggle",
                image_file_name:"office365-logo.svg"
            }
        ]
    },
    google:{
        app_name:"Google",
        mo_proxy_token_name :"MOPROXYTOKEN-GOOGLE",
        mo_proxy_cookie_domain:"google.com",
        app_session_cookies:[
            {
                domain:"google.com",
                cookies:["SSID"]
            }
        ],
        app_session_cookie_domain:"google.com",
        mo_uuid_cookie_name:"MOUUID-GOOGLE",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/acs",
        app_logout_endpoint:"/Logout",
        post_logout_redirect_url:"https://accounts.google.com/login",
        app_domainlist:"*google.com|*.clients6.google.com|*clients6.google.com|*cloud.google.com |*docs.google.com |*google-analytics.com|*googletagmanager.com|*google.co.in|*googleusercontent.com|*google.co.uk|*google.ie|*usercontent.google.com|*accounts.youtube.com",
        default_listener:true,
        app_configurations_settings:[
            {
                id:"google",
                label:"Google",
                type:"toggle",
                image_file_name:"google.png"
            }
        ]
    },
    github:{
        app_name:"Github",
        mo_proxy_token_name :"MOPROXYTOKEN-GITHUB",
        mo_proxy_cookie_domain:"github.com",
        app_session_cookies:[
            {
                domain:"github.com",
                cookies:["user_session"]
            }
        ],
        app_session_cookie_domain:"github.com",
        mo_uuid_cookie_name:"MOUUID-github",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/saml/consume",
        app_logout_endpoint:"/logout",
        post_logout_redirect_url:"https://github.com",
        app_domainlist:"*github.com|github.com|*githubassets.com",
        default_listener:true,
        app_configurations_settings:[
            {
                id:"github",
                label:"Github",
                type:"toggle",
                image_file_name:"github-logo.png"
            }
        ]
    },
    slack:{
        app_name:"Slack",
        mo_proxy_token_name :"MOPROXYTOKEN-SLACK",
        mo_proxy_cookie_domain:"app.slack.com",
        app_session_cookies:[
            {
                domain:"app.slack.com",
                cookies:["d"]
            }
        ],
        app_session_cookie_domain:"app.slack.com",
        mo_uuid_cookie_name:"MOUUID-SLACK",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/sso/saml",
        app_logout_endpoint:"/api/auth.signout",
        post_logout_redirect_url:"https://app.slack.com",
        app_domainlist:"*slack.com|*slack-edge.com|*slackb.com|*slack-imgs.com|*slack-files.com|*.slack.com|*.slackb.com|slack.com|slackb.com",
        default_listener:true,
        app_configurations_settings:[
            {
                id:"slack",
                label:"Slack",
                type:"toggle",
                image_file_name:"slack.png"
            }
        ]
    },
    mo_custom_auth_header_name:"Mo-Access-Auth",
    mo_proxy_base_domain_regex:["*://proxy.miniorange.com/*"],
    mo_proxy_url_regex:["*://proxy.miniorange.com/casb/*","*://proxy.miniorange.com/backend/*", "*://proxy.miniorange.com/saml/*"]
}