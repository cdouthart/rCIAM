---
name: gortex-openid-conformance-callandstoponfailure-addobintentidtoidtokenclaims
description: "Work in the openid/conformance · callAndStopOnFailure · AddOBIntentIdToIdTokenClaims area — 204 symbols across 94 files (68% cohesion)"
---

# openid/conformance · callAndStopOnFailure · AddOBIntentIdToIdTokenClaims

204 symbols | 94 files | 68% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/AddOBIntentIdToIdTokenClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureMTLSRequestContainsValidClientId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilEncryptRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddAccountRequestIdToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddClientAssertionToPAREndpointParameters.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddClientIdToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddIssToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddNbfToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddNonceToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddScopeToTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallAccountRequestsEndpointWithBearerToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingDpopNonceErrorAndReturnFullResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfAccountRequestsEndpointResponseError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ConvertAuthorizationEndpointRequestToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateAuthorizationEndpointRequestFromClientInformation.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateRefreshTokenRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs201.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/Fapi2DPoPNegativeConditions.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OpenBankingUkAddScaAcrClaimToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SerializeRequestObjectWithNullAlgorithm.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAccountScopeOnTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseModeToJWT.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseTypeToCodeIdtoken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopHtmHtuForConsentEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopProofNonceForAuthorizationServer.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetProtectedResourceUrlToAccountsEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetProtectedResourceUrlToSingleResourceEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireDpopAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireDpopClientCredentialAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireMtlsAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireMtlsClientCredentialsAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalTestEssentialAcrScaClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationRequestWithoutNonceSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestEssentialAcrScaClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2ServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2TestEssentialAcrScaClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriSignedRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsigned.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/AbstractConditionSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/ConditionSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddJARMToServerConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddOpenBankingUkClaimsToAuthorizationCodeGrant.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddOpenBankingUkClaimsToAuthorizationEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddPARToServerConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddPlainFAPIToServerConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/GenerateOpenBankingBrazilAccountsEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/GenerateOpenBankingUkAccountsEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/GenerateOpenInsuranceBrazilResourcesEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecret.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecretBasic.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecretJwt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecretPost.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgES256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgHS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithPrivateKeyJwt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithSelfSignedTlsClientAuth.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithTlsClientAuth.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithSelfSignedTlsClientAuth.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithTlsClientAuth.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddMTLSClientAuthenticationToPAREndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddMTLSClientAuthenticationToTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddPrivateKeyJWTClientAuthenticationToBackchannelRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CDRAuthorizationEndpointSetup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CallDynamicRegistrationEndpointAndVerifySuccessfulResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateDpopProofSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionAndAddToPAREndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionAndAddToTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionWithIssAudAndAddToPAREndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionWithIssAudAndAddToTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/FAPI1AdvOpenBankingUkAuthorizationEndpointSetup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/FAPIAuthorizationEndpointSetup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/FAPIBrV2AuthorizationEndpointSetup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OIDCCCreateDynamicClientRegistrationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingBrazilPreAuthorizationSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingKSAPreAuthorizationSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingUkAuthorizationEndpointSetup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingUkPreAuthorizationSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/SetupPkceAndAddToAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/Command.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/ConditionCallBuilder.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/AbstractVPID2WalletTest.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/AddOBIntentIdToIdTokenClaims.java` | AddOBIntentIdToIdTokenClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureMTLSRequestContainsValidClientId.java` | EnsureMTLSRequestContainsValidClientId |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilEncryptRequestObject.java` | FAPIBrazilEncryptRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddAccountRequestIdToAuthorizationEndpointRequest.java` | AddAccountRequestIdToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddClientAssertionToPAREndpointParameters.java` | AddClientAssertionToPAREndpointParameters, CLIENT_ASSERTION |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddClientIdToRequestObject.java` | AddClientIdToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddIssToRequestObject.java` | AddIssToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddNbfToRequestObject.java` | AddNbfToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddNonceToAuthorizationEndpointRequest.java` | AddNonceToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddScopeToTokenEndpointRequest.java` | AddScopeToTokenEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallAccountRequestsEndpointWithBearerToken.java` | ACCOUNT_REQUESTS_RESOURCE_V4, ACCOUNT_REQUESTS_RESOURCE_V2, CallAccountRequestsEndpointWithBearerToken, ACCOUNT_REQUESTS_RESOURCE_V3 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingDpopNonceErrorAndReturnFullResponse.java` | CallTokenEndpointAllowingDpopNonceErrorAndReturnFullResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfAccountRequestsEndpointResponseError.java` | CheckIfAccountRequestsEndpointResponseError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ConvertAuthorizationEndpointRequestToRequestObject.java` | ConvertAuthorizationEndpointRequestToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateAuthorizationEndpointRequestFromClientInformation.java` | CreateAuthorizationEndpointRequestFromClientInformation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateRefreshTokenRequest.java` | CreateRefreshTokenRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs201.java` | getExpectedStatusCode, EnsureHttpStatusCodeIs201 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/Fapi2DPoPNegativeConditions.java` | MultipleProofs, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OpenBankingUkAddScaAcrClaimToAuthorizationEndpointRequest.java` | OpenBankingUkAddScaAcrClaimToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SerializeRequestObjectWithNullAlgorithm.java` | getSuccessMsg, SerializeRequestObjectWithNullAlgorithm, getClaimsNotFoundErrorMsg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAccountScopeOnTokenEndpointRequest.java` | SetAccountScopeOnTokenEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseModeToJWT.java` | SetAuthorizationEndpointRequestResponseModeToJWT |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseTypeToCodeIdtoken.java` | SetAuthorizationEndpointRequestResponseTypeToCodeIdtoken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopHtmHtuForConsentEndpoint.java` | SetDpopHtmHtuForConsentEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopProofNonceForAuthorizationServer.java` | SetDpopProofNonceForAuthorizationServer |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetProtectedResourceUrlToAccountsEndpoint.java` | ACCOUNTS_RESOURCE, SetProtectedResourceUrlToAccountsEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetProtectedResourceUrlToSingleResourceEndpoint.java` | SetProtectedResourceUrlToSingleResourceEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireDpopAccessToken.java` | RequireDpopAccessToken, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireDpopClientCredentialAccessToken.java` | evaluate, RequireDpopClientCredentialAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireMtlsAccessToken.java` | evaluate, RequireMtlsAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireMtlsClientCredentialsAccessToken.java` | evaluate, RequireMtlsClientCredentialsAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalServerTestModule.java` | evaluate, encrypt, evaluate, isSecondClient, OpenBankingKSAResourceConfiguration, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalTestEssentialAcrScaClaim.java` | evaluate, OpenBankingUkAuthorizationEndpointOverridingSetup |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ServerTestModule.java` | encrypt, evaluate, OpenBankingUkResourceConfiguration, isSecondClient, isJarm, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationRequestWithoutNonceSuccess.java` | FAPI2SPID2EnsureAuthorizationRequestWithoutNonceSuccess, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestEssentialAcrScaClaim.java` | evaluate, OpenBankingUkAuthorizationEndpointOverridingSetup |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1.java` | evaluate, evaluate, OpenBankingUkClientRegistrationSteps, OpenBankingUkResourceConfiguration, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2ServerTestModule.java` | isSecondClient, CreateAuthorizationRequestObjectSteps, buildRedirect, isSecondClient, OpenBankingUkResourceConfiguration, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2TestEssentialAcrScaClaim.java` | evaluate, OpenBankingUkAuthorizationEndpointOverridingSetup |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java` | ConfigureClientForClientSecretJwt, AddBasicAuthClientSecretAuthenticationToTokenRequest, evaluate, evaluate, AddFormBasedClientSecretAuthenticationToTokenRequest, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriSignedRS256.java` | evaluate, CreateAuthorizationRedirectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsigned.java` | CreateAuthorizationRedirectSteps, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java` | CreateAuthorizationRedirectSteps, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java` | setupSelfSignedTlsClientAuth, setupTlsClientAuth |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/AbstractConditionSequence.java` | requirements, replace, conditionClass, builder, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/ConditionSequence.java` | getTestExecutionUnits, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddJARMToServerConfiguration.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddOpenBankingUkClaimsToAuthorizationCodeGrant.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddOpenBankingUkClaimsToAuthorizationEndpointResponse.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddPARToServerConfiguration.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/AddPlainFAPIToServerConfiguration.java` | evaluate, AddPlainFAPIToServerConfiguration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/GenerateOpenBankingBrazilAccountsEndpointResponse.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/GenerateOpenBankingUkAccountsEndpointResponse.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/GenerateOpenInsuranceBrazilResourcesEndpointResponse.java` | evaluate, GenerateOpenInsuranceBrazilResourcesEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecret.java` | evaluate, OIDCCRegisterClientWithClientSecret |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecretBasic.java` | evaluate, OIDCCRegisterClientWithClientSecretBasic |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecretJwt.java` | OIDCCRegisterClientWithClientSecretJwt, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithClientSecretPost.java` | OIDCCRegisterClientWithClientSecretPost, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgES256.java` | evaluate, OIDCCRegisterClientWithIdTokenSignedResponseAlgES256 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgHS256.java` | OIDCCRegisterClientWithIdTokenSignedResponseAlgHS256, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgNone.java` | OIDCCRegisterClientWithIdTokenSignedResponseAlgNone, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgRS256.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithNone.java` | evaluate, OIDCCRegisterClientWithNone |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithPrivateKeyJwt.java` | OIDCCRegisterClientWithPrivateKeyJwt, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithSelfSignedTlsClientAuth.java` | evaluate, OIDCCRegisterClientWithSelfSignedTlsClientAuth |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithTlsClientAuth.java` | evaluate, OIDCCRegisterClientWithTlsClientAuth |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithSelfSignedTlsClientAuth.java` | evaluate, OIDCCValidateClientAuthenticationWithSelfSignedTlsClientAuth |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithTlsClientAuth.java` | evaluate, OIDCCValidateClientAuthenticationWithTlsClientAuth |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddMTLSClientAuthenticationToPAREndpointRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddMTLSClientAuthenticationToTokenEndpointRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddPrivateKeyJWTClientAuthenticationToBackchannelRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CDRAuthorizationEndpointSetup.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CallDynamicRegistrationEndpointAndVerifySuccessfulResponse.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateDpopProofSteps.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionAndAddToPAREndpointRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionAndAddToTokenEndpointRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionWithIssAudAndAddToPAREndpointRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateJWTClientAuthenticationAssertionWithIssAudAndAddToTokenEndpointRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/FAPI1AdvOpenBankingUkAuthorizationEndpointSetup.java` | evaluate, FAPI1AdvOpenBankingUkAuthorizationEndpointSetup |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/FAPIAuthorizationEndpointSetup.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/FAPIBrV2AuthorizationEndpointSetup.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OIDCCCreateDynamicClientRegistrationRequest.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingBrazilPreAuthorizationSteps.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingKSAPreAuthorizationSteps.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingUkAuthorizationEndpointSetup.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingUkPreAuthorizationSteps.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestExpectingErrorSteps.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestSteps.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/SetupPkceAndAddToAuthorizationRequest.java` | SetupPkceAndAddToAuthorizationRequest, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java` | call, sequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/Command.java` | key, exposeEnvironmentString |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/ConditionCallBuilder.java` | skipIfStringMissing, skipIfStringsMissing, skipIfStringsMissing, skipIfObjectMissing, skipIfObjectMissing, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/AbstractVPID2WalletTest.java` | CreateAuthorizationRedirectStepsSignedRequestUri, evaluate, evaluate, evaluate, CreateAuthorizationRedirectStepsUnsignedRequestUri |

## Connected Communities

- **openid/conformance · evaluate · AddPromptNoneToAuthorizationEndpointRequest** (44 cross-edges)
- **openid/conformance · callAndContinueOnFailure** (44 cross-edges)
- **openid/conformance · condition** (15 cross-edges)
- **openid/conformance · callAndStopOnFailure · Condition** (7 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-318")
explore(operation:"context", task:"understand openid/conformance · callAndStopOnFailure · AddOBIntentIdToIdTokenClaims", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
