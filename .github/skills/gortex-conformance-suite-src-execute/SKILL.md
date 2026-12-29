---
name: gortex-conformance-suite-src-execute
description: "Work in the conformance-suite/src · execute area — 2900 symbols across 306 files (91% cohesion)"
---

# conformance-suite/src · execute

2900 symbols | 306 files | 91% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/AbstractCondition.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/Condition.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/ConditionError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CreateEffectiveAuthorizationRequestParameters.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/frontchannel/BrowserApiRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateEntityStatementMetadataPolicy.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/Environment.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/util/JWTUtil.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/util/TemplateProcessor.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletClientIdScheme.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/CorrectnessTests.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/archunit/ArchUnit_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/AbstractCondition_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddACRClaimToIdTokenClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddAudValueAsArrayToIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddCHashToIdTokenClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddVpTokenToAuthorizationEndpointResponseParams_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AustraliaConnectIdEnsureAuthorizationRequestContainsNoUserinfoIdentityClaimsTest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CalculateAtHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CalculateCHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForClientCertificate_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForInvalidCharsInNonce_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForInvalidCharsInState_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedClaimsInBindingJwt_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedClaimsInClaimsParameter_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedClaimsInRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedOpenIdClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedParametersInBindingJwtHeader_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckNonceMaximumLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckNotificationCallbackOnlyAuthReqId_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckRequestObjectClaimsParameterMemberValues_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckRequestObjectClaimsParameterValues_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckStateLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CreateEffectiveAuthorizationRequestParameters_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CreateFapiInteractionIdIfNeeded_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EncryptIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureClientAssertionSignatureAlgorithmMatchesRegistered_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureClientAssertionTypeIsJwt_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureClientJwksDoesNotContainPrivateOrSymmetricKeys_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureOpenIDInScopeRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureResponseTypeIsCodeIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureResponseTypeIsCode_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureValidRedirectUriForAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractClientAssertion_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractClientCertificateFromRequestHeaders_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractClientCertificateFromTokenEndpointRequestHeaders_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractJWKsFromStaticClientConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractNonceFromAuthorizationRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractServerSigningAlg_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentConsentResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIEnsureClientJwksContainsAnEncryptionKey_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIEnsureMinimumServerKeyLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectExp_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectSigningAlg_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/LoadRequestedIdTokenClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientAssertionAudClaimForPAREndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientAssertionAudClaimIsIssuerAsString_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientAssertionClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientCertificateForTlsClientAuth_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateRequestObjectSignatureAgainstX5cHeader_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateRequestObjectSignature_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/VerifyBearerTokenHeaderCallback_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateRegistrationClientUriQueryParams_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/dynregistration/OIDCCValidateClientRedirectUris_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/dynregistration/ValidateClientGrantTypes_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddAccountRequestIdToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddAudToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddBasicAuthClientSecretAuthenticationParameters_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddBindingMessageToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddClientAssertionToBackchannelAuthenticationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddClientAssertionToTokenEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddClientNameToDynamicRegistrationRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddEncryptionParametersToClientMetadata_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddEndToEndIdToPaymentRequestEntityClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddExpIs5MinutesInPastToClientAssertionClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddExpValueIs70MinutesInFutureToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddFAPIFinancialIdToRequestHeaders_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddFAPIInteractionIdToResourceEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddFormBasedClientSecretAuthenticationParameters_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddIssForSecondClientToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddIssToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddLoginHintFromConfigurationToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddMTLSEndpointAliasesToEnvironment_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddMultipleHintsToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddMultipleRedirectUriToDynamicRegistrationRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddNbfValueIs10MinutesInFutureToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddNbfValueIs70MinutesInPastToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddPotentiallyBadBindingMessageToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddPromptLoginToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddRedirectUriToDynamicRegistrationRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddRequestedExp300sToAuthorizationEndpointRequestResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddRequestedExp30SToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddWrongAudToClientAssertionClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoysTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AustraliaConnectIdCheckClaimsSupported_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AustraliaConnectIdEnsureAuthorizationRequestContainsNoAcrClaimsTest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/BuildPlainRedirectToAuthorizationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/BuildRequestObjectByValueRedirectToAuthorizationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallAccountRequestsEndpointWithBearerToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallDynamicRegistrationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallProtectedResource_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallTokenEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ChangeIdTokenToAlgNone_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointContentType_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointErrorHttpStatus_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointHttpStatus200_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointHttpStatus400_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckDiscEndpointAllEndpointsAreHttps_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckDiscEndpointGrantTypesSupportedContainsAuthorizationCode_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckDiscEndpointIssuer_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromAuthorizationEndpointErrorInvalidRequestOrInvalidRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointErrorInvalidBindingMessage_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointErrorInvalidRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidGrant_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForAccessTokenValue_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForDateHeaderInResourceResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForFAPIInteractionIdInResourceResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForRefreshTokenValue_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForScopesInTokenResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForSubjectInIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIdTokenAuthTimeClaimsSameIfPresent_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIdTokenAuthTimeIsRecentIfPresent_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfAccountRequestsEndpointResponseError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfAuthorizationEndpointError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfClientIdInX509CertSanDns_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfTokenEndpointResponseError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckMatchingCallbackParameters_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckSecondIdTokenAuthTimeIsLaterIfPresent_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckServerKeysIsValid_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckStateInAuthorizationResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTLSClientCertificateBoundAccessTokensTrue_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointCacheHeaders_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus503_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatusIs400Allowing401ForInvalidClientError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatusNot200_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointRetryAfterHeaders_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointReturnedJsonContentType_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CompareIdTokenClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ConvertAuthorizationEndpointRequestToRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CopyAcrValueFromDynamicRegistrationTemplateToClientConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateBadRedirectUriByAppending_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateBadRedirectUri_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateCIBANotificationEndpointUri_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateClientAuthenticationAssertionClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateClientEncryptionKeyIfMissing_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateCreateAccountRequestRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateInvalidCIBANotificationEndpointUri_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateLongRandomClientNotificationToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreatePlainCodeChallenge_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomClientNotificationToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomCodeVerifier_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomFAPIInteractionId_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomNonceValue_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomStateValue_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRedirectUri_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateS256CodeChallenge_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateTokenEndpointRequestForAuthorizationCodeGrant_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateTokenEndpointRequestForClientCredentialsGrant_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/DecryptResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/DisallowAccessTokenInQuery_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureErrorFromAuthorizationEndpointResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureErrorTokenEndpointSlowdownOrAuthorizationPending_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureIdTokenContainsRequestedClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureIdTokenDoesNotContainNonRequestedClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureIncomingRequestContentTypeIsFormUrlEncoded_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestObjectInvalidRequestUriOrAccessDeniedError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMatchingFAPIInteractionId_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMemberValuesInClaimNameReferenceToMemberNamesInClaimSources_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenEntropy_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthenticationRequestIdEntropy_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthenticationRequestIdLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeEntropy_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumPkceCodeVerifierEntropy_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenEntropy_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenLength_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureRecommendedAuthenticationRequestIdEntropy_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureResourceResponseReturnedJsonContentType_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsMTLS_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureUnsupportedResponseTypeOrInvalidRequestError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureUserInfoUpdatedAtValid_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExpectExpiredTokenErrorFromTokenEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExpectServerDoesNotCallNotificationEndpointTwice_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractAccessTokenFromTokenResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractAccountRequestIdFromAccountRequestsEndpointResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractAuthorizationCodeFromAuthorizationResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractBrowserApiResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractClientNameFromStoredConfig_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractExpiresInFromTokenEndpointResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractIdTokenFromTokenResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractImplicitHashToCallbackResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractInitialAccessTokenFromStoredConfig_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractMTLSCertificatesFromConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractSHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrasilCreateConsentRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilAddConsentIdToClientScope_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilConsentEndpointResponseValidatePermissions_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilCreatePaymentConsentRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilExtractClientMTLSCertificateSubject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilSignPaymentConsentRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAAddAcrValuesToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAValidateIdTokenACRClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAValidateIdTokenAuthRequestIdClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAValidateRtHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIRWCheckDiscEndpointResponseTypesSupported_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIValidateIdTokenEncryptionAlg_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIValidateRequestObjectIdTokenACRClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FetchServerKeys_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GenerateRS256ClientJWKs_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetDynamicServerConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetResourceEndpointConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetStaticClientConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetStaticServerConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/OIDCCCheckIdTokenSigningAlgValuesSupportedAlgNone_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/OIDCCCheckScopesSupportedContainScopeTest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ParseVpTokenAsMdoc_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ParseVpTokenAsSdJwt_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveAudFromRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveExpFromRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveIatFromRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveIssFromRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveJtiFromRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveNbfFromRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ReorderGrantTypesInDynamicRegistrationRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ReverseScopeOrderInAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SerializeRequestObjectWithNullAlgorithm_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetAccountScopeOnTokenEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseTypeFromEnvironment_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetClientAuthenticationAudIssuerIdentifierToBackchannelAuthenticationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetClientAuthenticationAudToBackchannelAuthenticationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetClientAuthenticationAudTokenEndpointToBackchannelAuthenticationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetDpopAccessTokenHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetPermissiveAcceptHeaderForResourceEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetUtf8JsonAcceptHeadersForResourceEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignClientAuthenticationAssertion_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignDpopProof_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignFakeIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignRequestObject_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/StoreOriginalClientConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/UnregisterDynamicallyRegisteredClient_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateAuthenticationRequestIdExpiresIn_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateAuthenticationRequestIdInterval_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateAuthenticationRequestId_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateClientJWKsPrivatePart_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateClientJWKsPublicPart_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateClientPrivateKeysAreDifferent_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateCredentialCnfJwkIsPublicKey_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateCredentialJWTIat_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorDescriptionFromTokenEndpointResponseError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorFromTokenEndpointResponseError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorResponseFromBackchannelAuthenticationEndpoint_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorUriFromTokenEndpointResponseError_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateExpiresIn_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstAcrValuesRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenFromTokenResponseEncryption_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenNotIncludeCHashAndSHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenSignature_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateJARMExp_Recommendations_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateMTLSCertificatesAsX509_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateMTLSCertificatesHeader_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateRefreshTokenNotRotated_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateSHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateSdJwtKbSdHash_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateServerJWKs_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateUserInfoStandardClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyIdTokenSubConsistentHybridFlow_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyNewJwksHasNewSigningKey_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyNewJwksStillHasOldSigningKey_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyNoStateInAuthorizationResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyScopesReturnedInAuthorizationEndpointIdToken_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyUserInfoAndIdTokenInAuthorizationEndpointSameSub_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckCIBAServerConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckDistinctKeyIdValueInServerJWKs_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckForKeyIdInServerJWKs_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckServerConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CreateRandomImplicitSubmitUrl_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/EnsureIncomingTls12WithSecureCipherOrTls13_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/EnsureTLS12_WithFAPICiphers_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ClearAccessTokenFromRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/EnsureBearerAccessTokenNotInParams_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ExtractFapiDateHeader_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ExtractFapiInteractionIdHeader_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ExtractFapiIpAddressHeader_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/FAPIBrazilGenerateNewPaymentInitiationResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/OIDCCLoadUserInfoWithAggregatedClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/AddVerifiedClaimsFromUserinfoToAuthorizationEndpointRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateElectronicRecordsSupportedInServerConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateEvidenceSupportedInServerConfiguration_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsInUserinfoAgainstOPMetadata_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsInUserinfoResponseAgainstRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsResponseAgainstSchema_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/fapiciba/rp/BackchannelRequestRequestedExpiryIsAnInteger_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/logging/LogApi_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/openid/federation/CompareTrustChains_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/openid/federation/ValidateEntityMetadataClaims_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/security/PathMatchingTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/util/HoverflyUtil.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/util/JWTUtil_UnitTest.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/AbstractCondition.java` | error, cause, message, message, map, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/Condition.java` | getMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/ConditionError.java` | message, enableSuppression, message, isPreOrPostError, testId, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CreateEffectiveAuthorizationRequestParameters.java` | MAX_AGE, PROMPT, RESPONSE_TYPE, NONCE, STATE, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/frontchannel/BrowserApiRequest.java` | getRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateEntityStatementMetadataPolicy.java` | isNull, element |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/Environment.java` | value, from, key, putInteger, to, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/util/JWTUtil.java` | jwtClaimsSetAsJsonObject, jwt |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/util/TemplateProcessor.java` | name, env, name |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletClientIdScheme.java` | toString |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/CorrectnessTests.java` | Test |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/archunit/ArchUnit_UnitTest.java` | ArchUnit_UnitTest, BeforeEach, doNotCallJsonElementGetAs, setup |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/AbstractCondition_UnitTest.java` | testError_stringJsonObject, setUp, testError_stringMap, testError_string |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddACRClaimToIdTokenClaims_UnitTest.java` | eventLog, AddACRClaimToIdTokenClaims_UnitTest, claims, testEvaluate_noError, testEvaluate_evaluateCorrectPrecedence, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddAudValueAsArrayToIdToken_UnitTest.java` | claims, setUp, eventLog, env, aud, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddCHashToIdTokenClaims_UnitTest.java` | env, testEvaluate_valueMissing, claims, eventLog, testEvaluate_addHash, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AddVpTokenToAuthorizationEndpointResponseParams_UnitTest.java` | testEvaluate_noError, AddVpTokenToAuthorizationEndpointResponseParams_UnitTest, eventLog, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/AustraliaConnectIdEnsureAuthorizationRequestContainsNoUserinfoIdentityClaimsTest_UnitTest.java` | testEvaluate_userinfoClaims, testEvaluate_blankUserinfoClaims, env, addUserinfoClaims, addRequestClaims, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CalculateAtHash_UnitTest.java` | env, CalculateAtHash_UnitTest, setUp, testEvaluate_noError, testEvaluate_InvalidAlgorithm, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CalculateCHash_UnitTest.java` | testEvaluate_InvalidAlgorithm, CalculateCHash_UnitTest, authorizationCode, cond, testEvaluate_noError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForClientCertificate_UnitTest.java` | CheckForClientCertificate_UnitTest, testEvaluate_valueMissing, eventLog, testEvaluate_valuePresent, certificate, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForInvalidCharsInNonce_UnitTest.java` | cond, eventLog, setUp, env, CheckForInvalidCharsInNonce_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForInvalidCharsInState_UnitTest.java` | setUp, env, cond, testEvaluate_noErrors, testEvaluate_invalidCharacters, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedClaimsInBindingJwt_UnitTest.java` | env, testEvaluate_noErrors, eventLog, testEvaluate_misspeltClaim, CheckForUnexpectedClaimsInBindingJwt_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedClaimsInClaimsParameter_UnitTest.java` | cond, testEvaluate_invalidClaim, testEvaluate_noErrors, setUp, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedClaimsInRequestObject_UnitTest.java` | cond, eventLog, env, CheckForUnexpectedClaimsInRequestObject_UnitTest, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedOpenIdClaims_UnitTest.java` | cond, eventLog, CheckForUnexpectedOpenIdClaims_UnitTest, env, testEvaluate_invalidClaim, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckForUnexpectedParametersInBindingJwtHeader_UnitTest.java` | testEvaluate_misspeltClaim, env, cond, eventLog, CheckForUnexpectedParametersInBindingJwtHeader_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckNonceMaximumLength_UnitTest.java` | CheckNonceMaximumLength_UnitTest, testEvaluate_invalidLength, testEvaluate_noErrors, eventLog, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckNotificationCallbackOnlyAuthReqId_UnitTest.java` | cond, testEvaluate_caseEmpty, setUp, env, testEvaluate_caseNull, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckRequestObjectClaimsParameterMemberValues_UnitTest.java` | testEvaluate_invalidClaimValue1, testEvaluate_invalidClaimValue, env, eventLog, CheckRequestObjectClaimsParameterMemberValues_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckRequestObjectClaimsParameterValues_UnitTest.java` | CheckRequestObjectClaimsParameterValues_UnitTest, testEvaluate_invalidClaimValue, env, eventLog, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CheckStateLength_UnitTest.java` | eventLog, testEvaluate_invalidLength, env, testEvaluate_noErrors, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CreateEffectiveAuthorizationRequestParameters_UnitTest.java` | testEvaluate_maxAgeNullInRequestObjectNotNullInHttpRequest, CreateEffectiveAuthorizationRequestParameters_UnitTest, testEvaluate_noRequestObject, testEvaluate_withRequestObject, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/CreateFapiInteractionIdIfNeeded_UnitTest.java` | interactionId, setUp, env, test_create, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EncryptIdToken_UnitTest.java` | testEvaluate_success, setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureClientAssertionSignatureAlgorithmMatchesRegistered_UnitTest.java` | EnsureClientAssertionSignatureAlgorithmMatchesRegistered_UnitTest, setUp, eventLog, testEvaluate_Fail, testEvaluate_Success, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureClientAssertionTypeIsJwt_UnitTest.java` | invalidTokenEndpointRequest, testEvaluate_valueMismatch, setUp, testEvaluate_valueMissing, EnsureClientAssertionTypeIsJwt_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureClientJwksDoesNotContainPrivateOrSymmetricKeys_UnitTest.java` | BAD_JWKS, testEvaluate_symmetricKeys, GOOD_JWKS, cond, EnsureClientJwksDoesNotContainPrivateOrSymmetricKeys_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureOpenIDInScopeRequest_UnitTest.java` | test_empty, emptyScope, test_good, test_only, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureResponseTypeIsCodeIdToken_UnitTest.java` | eventLog, invalidAuthorizationEndpointRequest, env, testEvaluate_valuePresent, EnsureResponseTypeIsCodeIdToken_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureResponseTypeIsCode_UnitTest.java` | EnsureResponseTypeIsCode_UnitTest, invalidAuthorizationEndpointRequest, eventLog, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/EnsureValidRedirectUriForAuthorizationEndpointRequest_UnitTest.java` | setUp, testEvaluate_noErrorHttps, env, testEvaluate_httpWhenNotCode, testEvaluate_noErrorNativeWithHttpLocalhost, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractClientAssertion_UnitTest.java` | env, testEvaluate_valuePresent, tokenEndpointRequest, testEvaluate_valueMissing, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractClientCertificateFromRequestHeaders_UnitTest.java` | testEvaluate_valuePresent, env, eventLog, testEvaluate_valueMissing, ExtractClientCertificateFromRequestHeaders_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractClientCertificateFromTokenEndpointRequestHeaders_UnitTest.java` | cond, eventLog, setUp, evaluate, tokenEndpointRequest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractJWKsFromStaticClientConfiguration_UnitTest.java` | publicJwks, ExtractJWKsFromStaticClientConfiguration_UnitTest, client, eventLog, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractNonceFromAuthorizationRequest_UnitTest.java` | env, noParams, test_only, nonce, test_bad, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ExtractServerSigningAlg_UnitTest.java` | env, eventLog, testEvaluate_goodValues, invalidJwks, ExtractServerSigningAlg_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentConsentResponse_UnitTest.java` | consentRequestClaimsAudString, testEvaluate_claimsMissing, testEvaluate_valuesPresent, testEvaluate_jwksMissing, AUD_VALUE, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIEnsureClientJwksContainsAnEncryptionKey_UnitTest.java` | client, jwks, cond, testNoEncKey, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIEnsureMinimumServerKeyLength_UnitTest.java` | testEvaluate_jwksMissing, rsa2048, buildJwks, FAPIEnsureMinimumServerKeyLength_UnitTest, testEvaluate_shortRSA, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectExp_UnitTest.java` | env, claims, env, setUp, testEvaluate_validExpFuture, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectSigningAlg_UnitTest.java` | FAPIValidateRequestObjectSigningAlg_UnitTest, setUp, testEvaluate_noError, addRequestObject, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/LoadRequestedIdTokenClaims_UnitTest.java` | cond, testEvaluate_essentialAsString, requestedClaims, testEvaluate_noError, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientAssertionAudClaimForPAREndpoint_UnitTest.java` | audienceMtls, testEvaluate_emptyArray, server, cond, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientAssertionAudClaimIsIssuerAsString_UnitTest.java` | testEvaluate_issuerArray, testEvaluate_badIssuerArray, testEvaluate_issuer, issuer, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientAssertionClaims_UnitTest.java` | audienceMtls, setUp, testEvaluate_noErrorMtlsAud, testEvaluate_errorMtls, testEvaluate_invalidIatFuture, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateClientCertificateForTlsClientAuth_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateRequestObjectSignatureAgainstX5cHeader_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/ValidateRequestObjectSignature_UnitTest.java` | env, ValidateRequestObjectSignature_UnitTest, eventLog, setUp, cond |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/VerifyBearerTokenHeaderCallback_UnitTest.java` | testEvaluate_caseAuthorizationAsNotBearer, testEvaluate_caseGood, testEvaluate_caseHeadersAsEmpty, VerifyBearerTokenHeaderCallback_UnitTest, testEvaluate_caseAuthorizationAsEmpty, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateRegistrationClientUriQueryParams_UnitTest.java` | testEvaluate_extraQueryParameters, FAPIBrazilValidateRegistrationClientUriQueryParams_UnitTest, setUp, testEvaluate_noErrorClientIdAsQuery, testEvaluate_noError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/dynregistration/OIDCCValidateClientRedirectUris_UnitTest.java` | testEvaluate_noError, eventLog, OIDCCValidateClientRedirectUris_UnitTest, testEvaluate_invalidUri, testEvaluate_emptyArray, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/dynregistration/ValidateClientGrantTypes_UnitTest.java` | eventLog, testEvaluate_MissingImplicit, testEvaluate_GrantTypesIsIncludedButEmpty, testEvaluate_NoGrantTypesAtAll, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddAccountRequestIdToAuthorizationEndpointRequest_UnitTest.java` | requestId, cond, AddAccountRequestIdToAuthorizationEndpointRequest_UnitTest, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddAudToRequestObject_UnitTest.java` | cond, testEvaluate_presentAudValueAndEqualIssuer, setUp, env, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddBasicAuthClientSecretAuthenticationParameters_UnitTest.java` | cond, env, testEvaluate_noErrorUrlEncoding, testEvaluate_noError, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddBindingMessageToAuthorizationEndpointRequest_UnitTest.java` | AddBindingMessageToAuthorizationEndpointRequest_UnitTest, cond, setUp, eventLog, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddClientAssertionToBackchannelAuthenticationEndpoint_UnitTest.java` | testEvaluate, cond, eventLog, AddClientAssertionToBackchannelAuthenticationEndpoint_UnitTest, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddClientAssertionToTokenEndpointRequest_UnitTest.java` | eventLog, AddClientAssertionToTokenEndpointRequest_UnitTest, env, testEvaluate, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddClientNameToDynamicRegistrationRequest_UnitTest.java` | env, testEvaluate_withClientName, cond, testEvaluate_noClientName, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddEncryptionParametersToClientMetadata_UnitTest.java` | jwks, testHappyPathNoAlgEncInConfig, setUp, eventLog, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddEndToEndIdToPaymentRequestEntityClaims_UnitTest.java` | paymentsV4PayloadJson, eventLog, setUp, AddEndToEndIdToPaymentRequestEntityClaims_UnitTest, paymentsV3PayloadJson, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddExpIs5MinutesInPastToClientAssertionClaims_UnitTest.java` | setUp, env, cond, eventLog, AddExpIs5MinutesInPastToClientAssertionClaims_UnitTest |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddExpValueIs70MinutesInFutureToRequestObject_UnitTest.java` | eventLog, env, cond, testEvaluate_presentExpValue, testEvaluate_expValueIs70MinutesInTheFuture, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddFAPIFinancialIdToRequestHeaders_UnitTest.java` | testEvaluate, financialId, resourceConfig, testEvaluate_existingHeadersOverwrite, testEvaluate_noFinancialId, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddFAPIInteractionIdToResourceEndpointRequest_UnitTest.java` | env, testEvaluate_existingHeadersOverwrite, interactionId, testEvaluate, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddFormBasedClientSecretAuthenticationParameters_UnitTest.java` | tokenEndpointRequestFormParameters, eventLog, testEvaluate_valueMissing, testEvaluate_valuePresent, AddFormBasedClientSecretAuthenticationParameters_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddIssForSecondClientToRequestObject_UnitTest.java` | env, AddIssForSecondClientToRequestObject_UnitTest, cond, testEvaluate_presentIssValueAndNotEqualClientId, clientId, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddIssToRequestObject_UnitTest.java` | testEvaluate_presentIssValueAndEqualClientId, setUp, eventLog, cond, clientId, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddLoginHintFromConfigurationToAuthorizationEndpointRequest_UnitTest.java` | setUp, cond, testEvaluate_caseNoConfig, AddLoginHintFromConfigurationToAuthorizationEndpointRequest_UnitTest, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddMTLSEndpointAliasesToEnvironment_UnitTest.java` | testEvaluate_notPresentMtlsEndpointAliases, AddMTLSEndpointAliasesToEnvironment_UnitTest, testEvaluate_NotEndpointAliasedError, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddMultipleHintsToAuthorizationEndpointRequest_UnitTest.java` | eventLog, AddMultipleHintsToAuthorizationEndpointRequest_UnitTest, setUp, cond, env |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddMultipleRedirectUriToDynamicRegistrationRequest_UnitTest.java` | AddMultipleRedirectUriToDynamicRegistrationRequest_UnitTest, testEvaluate_noErrors, setUp, testEvaluate_missingRedirectUriInEnvironment, dynamicRegistrationRequest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddNbfValueIs10MinutesInFutureToRequestObject_UnitTest.java` | cond, AddNbfValueIs10MinutesInFutureToRequestObject_UnitTest, setUp, testEvaluate_nbfValueIs10MinutesInTheFuture, testEvaluate_presentNbfValue, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddNbfValueIs70MinutesInPastToRequestObject_UnitTest.java` | setUp, testEvaluate_presentNbfValue, env, eventLog, testEvaluate_nbfValueIs70MinutesInThePast, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddPotentiallyBadBindingMessageToAuthorizationEndpointRequest_UnitTest.java` | AddPotentiallyBadBindingMessageToAuthorizationEndpointRequest_UnitTest, POTENTIALLY_BAD_BINDING_MESSAGE, env, setUp, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddPromptLoginToAuthorizationEndpointRequest_UnitTest.java` | AddPromptLoginToAuthorizationEndpointRequest_UnitTest, cond, testEvaluate_presentPromptLogin, env, testEvaluate_missingAuthorizationEndpointRequest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddRedirectUriToDynamicRegistrationRequest_UnitTest.java` | env, testEvaluate_noErrors, AddRedirectUriToDynamicRegistrationRequest_UnitTest, eventLog, dynamicRegistrationRequest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddRequestedExp300sToAuthorizationEndpointRequestResponse_UnitTest.java` | AddRequestedExp300sToAuthorizationEndpointRequestResponse_UnitTest, testEvaluate_RequestedExpiryFieldValid, eventLog, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddRequestedExp30SToAuthorizationEndpointRequest_UnitTest.java` | testEvaluate_RequestedExpiryFieldValid, env, eventLog, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AddWrongAudToClientAssertionClaims_UnitTest.java` | env, AddWrongAudToClientAssertionClaims_UnitTest, cond, eventLog, setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AugmentRealJwksWithDecoysTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AustraliaConnectIdCheckClaimsSupported_UnitTest.java` | testEvaluate_singleClaimSupported, testEvaluate_allClaimsSupported, testEvaluate_noClaimsSupported, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/AustraliaConnectIdEnsureAuthorizationRequestContainsNoAcrClaimsTest_UnitTest.java` | request, eventLog, addRequestClaims, testEvaluate_idtokenMultipleAcr, testEvaluate_idtokenSingleAcr, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/BuildPlainRedirectToAuthorizationEndpoint_UnitTest.java` | setUp, server, testEvaluate, BuildPlainRedirectToAuthorizationEndpoint_UnitTest, clientId, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/BuildRequestObjectByValueRedirectToAuthorizationEndpoint_UnitTest.java` | BuildRequestObjectByValueRedirectToAuthorizationEndpoint_UnitTest, testEvaluate, alternateAuthorizationEndpointRequest, testEvaluate_override, testEvaluate_missingAuthorizationEndpointRequest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallAccountRequestsEndpointWithBearerToken_UnitTest.java` | testEvaluate_badToken, exampleToken, requestObject, CallAccountRequestsEndpointWithBearerToken_UnitTest, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallDynamicRegistrationEndpoint_UnitTest.java` | testEvaluate_noError, goodResponseNoRegistrationAPI, env, hoverfly, hoverfly, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallProtectedResource_UnitTest.java` | testEvaluate_missingToken, testEvaluate_badToken, hoverfly, bearerToken, testEvaluate_badServer, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure_UnitTest.java` | testEvaluate_noHeaders, testEvaluate_errorResponse, thisIsNotJsonText, env, testEvaluate_requestMissing, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CallTokenEndpoint_UnitTest.java` | testEvaluate_badResponse, cond, testEvaluate_emptyResponse, goodResponse, testEvaluate_nonexistingServer, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ChangeIdTokenToAlgNone_UnitTest.java` | eventLog, testEvaluate_good, setUp, cond, ChangeIdTokenToAlgNone_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointContentType_UnitTest.java` | eventLog, env, testEvaluate_notFoundContentType, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointErrorHttpStatus_UnitTest.java` | setUp, testEvaluate_caseInvalidRequest, testEvaluate_caseBadHttpStatusInvalidRequest, testEvaluate_caseInvalidRequestObject, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointHttpStatus200_UnitTest.java` | cond, CheckBackchannelAuthenticationEndpointHttpStatus200_UnitTest, eventLog, env, testEvaluate_withError400, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointHttpStatus400_UnitTest.java` | env, testEvaluate_wrongParameters, CheckBackchannelAuthenticationEndpointHttpStatus400_UnitTest, testEvaluate_noError, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckDiscEndpointAllEndpointsAreHttps_UnitTest.java` | eventLog, testEvaluate_notUrl, setUp, testEvaluate_notHttps, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckDiscEndpointGrantTypesSupportedContainsAuthorizationCode_UnitTest.java` | testEvaluate_error, testEvaluate_missing, testEvaluate_noError, setUp, CheckDiscEndpointGrantTypesSupportedContainsAuthorizationCode_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckDiscEndpointIssuer_UnitTest.java` | cond, env, testEvaluate_caseMatching, setUp, CheckDiscEndpointIssuer_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB_UnitTest.java` | CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB_UnitTest, testEvaluate_ErrorDescriptionFieldInvalidWithLF, cond, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromAuthorizationEndpointErrorInvalidRequestOrInvalidRequestObject_UnitTest.java` | CheckErrorFromAuthorizationEndpointErrorInvalidRequestOrInvalidRequestObject_UnitTest, cond, testEvaluate_caseInvalidClient, env, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointErrorInvalidBindingMessage_UnitTest.java` | testEvaluate_caseWrongError, setUp, testEvaluate_caseErrorEmpty, CheckErrorFromBackchannelAuthenticationEndpointErrorInvalidBindingMessage_UnitTest, testEvaluate_caseGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointErrorInvalidRequest_UnitTest.java` | testEvaluate_caseErrorEmpty, testEvaluate_caseGood, cond, setUp, testEvaluate_caseWrongError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointError_UnitTest.java` | testEvaluate_caseInvalidRequest, testEvaluate_caseInvalidRequestObject, testEvaluate_caseInvalidClient, testEvaluate_caseAccessDenied, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidRequest_UnitTest.java` | CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidRequest_UnitTest, testEvaluate_caseInvalidRequest, eventLog, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidGrant_UnitTest.java` | CheckErrorFromTokenEndpointResponseErrorInvalidGrant_UnitTest, cond, setUp, testEvaluate_ErrorValueEmpty, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForAccessTokenValue_UnitTest.java` | testEvaluate_valuePresent, env, testEvaluate_valueMissing, CheckForAccessTokenValue_UnitTest, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForDateHeaderInResourceResponse_UnitTest.java` | testEvaluate_noError, setUp, testEvaluate_missingDate, env, testEvaluate_invalidDate, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForFAPIInteractionIdInResourceResponse_UnitTest.java` | testEvaluate_noError, env, testEvaluate_uppercaseNoError, setUp, CheckForFAPIInteractionIdInResourceResponse_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForRefreshTokenValue_UnitTest.java` | badResponse, CheckForRefreshTokenValue_UnitTest, cond, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForScopesInTokenResponse_UnitTest.java` | testEvaluate_valueMissing, cond, testEvaluate_valuePresent, goodResponse, badResponse, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForSubjectInIdToken_UnitTest.java` | goodToken, testEvaluate_valuePresent, CheckForSubjectInIdToken_UnitTest, env, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIdTokenAuthTimeClaimsSameIfPresent_UnitTest.java` | testEvaluate_onlyFirstAuthTime, claims, testEvaluate_differentAuthTimes, cond, json, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIdTokenAuthTimeIsRecentIfPresent_UnitTest.java` | claims, testEvaluate_authTimeString, json, testEvaluate_nullAuthTimes, CheckIdTokenAuthTimeIsRecentIfPresent_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfAccountRequestsEndpointResponseError_UnitTest.java` | CheckIfAccountRequestsEndpointResponseError_UnitTest, errorParams, testEvaluate_noError, setUp, successParams, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfAuthorizationEndpointError_UnitTest.java` | cond, successParams, testEvaluate_noError, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfClientIdInX509CertSanDns_UnitTest.java` | testEvaluate_success, env, testEvaluate_valueMissing, cond, testEvaluate_clientIdWrong, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckIfTokenEndpointResponseError_UnitTest.java` | cond, eventLog, env, setUp, CheckIfTokenEndpointResponseError_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckMatchingCallbackParameters_UnitTest.java` | goodParams, uriWithoutSuffix, testEvaluate_withSuffix_badParams, eventLog, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckSecondIdTokenAuthTimeIsLaterIfPresent_UnitTest.java` | testEvaluate_onlyFirstAuthTime, createToken, claims, testEvaluate_secondHasLaterAuthTime, json, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckServerKeysIsValid_UnitTest.java` | eventLog, testEvaluate_noError, testEvaluate_errorWithUnsupportedServerJWKs, CheckServerKeysIsValid_UnitTest, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckStateInAuthorizationResponse_UnitTest.java` | testEvaluate_goodStateResponse, env, testEvaluate_wrongStateResponseWithInvalidRequestObject, responseWithoutState, testEvaluate_wrongStateResponse, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTLSClientCertificateBoundAccessTokensTrue_UnitTest.java` | testEvaluate_caseNull, eventLog, CheckTLSClientCertificateBoundAccessTokensTrue_UnitTest, setUp, testEvaluate_caseGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointCacheHeaders_UnitTest.java` | env, testEvaluate_badCacheControlArray, testEvaluate_isEmpty, setUp, testEvaluate_isGoodCacheControlArray, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus503_UnitTest.java` | setUp, testEvaluate, cond, env, CheckTokenEndpointHttpStatus503_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatusIs400Allowing401ForInvalidClientError_UnitTest.java` | testEvaluate_caseInvalidClient400, testEvaluate_caseBadHttpStatusInvalidClient, setUp, testEvaluate_caseBadErrorAccessDenied, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatusNot200_UnitTest.java` | testEvaluate_HttpStatusCodeNullError, testEvaluate_HttpStatusCode200, cond, env, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointRetryAfterHeaders_UnitTest.java` | testEvaluate_isEmpty, eventLog, testEvaluate_HasRetryAfter, env, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CheckTokenEndpointReturnedJsonContentType_UnitTest.java` | testEvaluate_invalid, env, testEvaluate_noError, eventLog, setHeader, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CompareIdTokenClaims_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ConvertAuthorizationEndpointRequestToRequestObject_UnitTest.java` | cond, testEvaluate_valueMissing, setUp, authorizationEndpointRequest, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CopyAcrValueFromDynamicRegistrationTemplateToClientConfiguration_UnitTest.java` | testEvaluate_missingInConfiguration, testEvaluate_NoError, CopyAcrValueFromDynamicRegistrationTemplateToClientConfiguration_UnitTest, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateBadRedirectUriByAppending_UnitTest.java` | testEvaluate_valueMissing, testEvaluate_valuePresent, env, eventLog, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateBadRedirectUri_UnitTest.java` | CreateBadRedirectUri_UnitTest, testEvaluate_valueMissing, eventLog, setUp, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateCIBANotificationEndpointUri_UnitTest.java` | testEvaluate_valuePresent, eventLog, testEvaluate_valueMissing, cond, testEvaluate_valueEmpty, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateClientAuthenticationAssertionClaims_UnitTest.java` | tokenEndpoint, clientId, CreateClientAuthenticationAssertionClaims_UnitTest, env, server, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateClientEncryptionKeyIfMissing_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateCreateAccountRequestRequest_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateInvalidCIBANotificationEndpointUri_UnitTest.java` | env, testEvaluate_valuePresent, CreateInvalidCIBANotificationEndpointUri_UnitTest, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateLongRandomClientNotificationToken_UnitTest.java` | testEvaluate, CreateLongRandomClientNotificationToken_UnitTest, eventLog, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreatePlainCodeChallenge_UnitTest.java` | cond, testMissing, testEvaluate, CreatePlainCodeChallenge_UnitTest, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomClientNotificationToken_UnitTest.java` | setUp, CreateRandomClientNotificationToken_UnitTest, cond, testEvaluate, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomCodeVerifier_UnitTest.java` | setUp, testEvaluate, env, cond, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomFAPIInteractionId_UnitTest.java` | env, CreateRandomFAPIInteractionId_UnitTest, testEvaluate, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomNonceValue_UnitTest.java` | env, testEvaluate, CreateRandomNonceValue_UnitTest, eventLog, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRandomStateValue_UnitTest.java` | testEvaluate, CreateRandomStateValue_UnitTest, cond, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateRedirectUri_UnitTest.java` | testEvaluate_valueEmpty, testEvaluate_valueMissing, cond, eventLog, testEvaluate_valuePresent, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateS256CodeChallenge_UnitTest.java` | setUp, eventLog, env, CreateS256CodeChallenge_UnitTest, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateTokenEndpointRequestForAuthorizationCodeGrant_UnitTest.java` | cond, env, eventLog, setUp, CreateTokenEndpointRequestForAuthorizationCodeGrant_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateTokenEndpointRequestForClientCredentialsGrant_UnitTest.java` | env, CreateTokenEndpointRequestForClientCredentialsGrant_UnitTest, setUp, clientWithScope, clientWithoutScope, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/DecryptResponse_UnitTest.java` | eventLog, cond, env, setUp, testEvaluate_valuePresent, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/DisallowAccessTokenInQuery_UnitTest.java` | env, testEvaluate_missingUrl, hoverfly, testEvaluate_disallowedQueryAccepted, testEvaluate_missingToken, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureErrorFromAuthorizationEndpointResponse_UnitTest.java` | cond, env, setUp, EnsureErrorFromAuthorizationEndpointResponse_UnitTest, testEvaluate_hasNotErrorField, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureErrorTokenEndpointSlowdownOrAuthorizationPending_UnitTest.java` | testEvalutate_isEmpty, EnsureErrorTokenEndpointSlowdownOrAuthorizationPending_UnitTest, testEvalutate_isGood, eventLog, testEvalutate_isBad, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureIdTokenContainsRequestedClaims_UnitTest.java` | testEvaluate_idTokenMissingSupportedClaim, setUp, eventLog, testEvaluate_idTokenMissingUnsupportedClaim, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureIdTokenDoesNotContainNonRequestedClaims_UnitTest.java` | testEvaluate_invalidClaim, EnsureIdTokenDoesNotContainNonRequestedClaims_UnitTest, env, setUp, testEvaluate_claimsFromScope, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureIncomingRequestContentTypeIsFormUrlEncoded_UnitTest.java` | cond, setUp, env, testEvaluate_noError, testEvaluate_noErrorWithCharset, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestObjectInvalidRequestUriOrAccessDeniedError_UnitTest.java` | eventLog, testEvaluate_successWithInvalidRequestObjectError, testEvaluate_successWithAccessDeniedError, testEvaluate_notExistErrorField, testEvaluate_successWithInvalidRequestError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMatchingFAPIInteractionId_UnitTest.java` | eventLog, setUp, testEvaluate_noErrorCaseInsensitive, interactionId, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMemberValuesInClaimNameReferenceToMemberNamesInClaimSources_UnitTest.java` | cond, eventLog, testEvaluate_missingClaimSources, EnsureMemberValuesInClaimNameReferenceToMemberNamesInClaimSources_UnitTest, testEvaluateDistributedClaims_noError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenEntropy_UnitTest.java` | eventLog, setUp, env, testEvaluate_entropyBad, testEvaluate_entropyGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenLength_UnitTest.java` | env, cond, setUp, testEvaluate_entropyBad, EnsureMinimumAccessTokenLength_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthenticationRequestIdEntropy_UnitTest.java` | testEvaluate_entropyGood, cond, EnsureMinimumAuthenticationRequestIdEntropy_UnitTest, env, testEvaluate_entropyBad, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthenticationRequestIdLength_UnitTest.java` | env, testEvaluate_lengthGood, EnsureMinimumAuthenticationRequestIdLength_UnitTest, testEvaluate_lengthBad, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeEntropy_UnitTest.java` | testEvaluate_entropyBad, EnsureMinimumAuthorizationCodeEntropy_UnitTest, cond, setUp, testEvaluate_entropyGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeLength_UnitTest.java` | setUp, testEvaluate_entropyBad, cond, eventLog, testEvaluate_entropyGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumPkceCodeVerifierEntropy_UnitTest.java` | testEvaluate_entropyGood, setUp, cond, testEvaluate_entropyBad, EnsureMinimumPkceCodeVerifierEntropy_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenEntropy_UnitTest.java` | env, cond, EnsureMinimumRefreshTokenEntropy_UnitTest, testEvaluate_entropyBad, testEvaluate_entropyGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenLength_UnitTest.java` | testEvaluate_entropyBad, setUp, testEvaluate_entropyGood, cond, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureRecommendedAuthenticationRequestIdEntropy_UnitTest.java` | env, cond, testEvaluate_entropyBad, eventLog, testEvaluate_entropyGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureResourceResponseReturnedJsonContentType_UnitTest.java` | testEvaluate_invalidType, eventLog, testEvaluate_contentTypeCannotParse, testEvaluate_invalidCharset, testEvaluate_missingCharset, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsMTLS_UnitTest.java` | eventLog, testEvaluate_supportsPKIOnly, env, testEvaluate_supportsPublicKeyOnly, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureUnsupportedResponseTypeOrInvalidRequestError_UnitTest.java` | EnsureUnsupportedResponseTypeOrInvalidRequestError_UnitTest, env, cond, testEvaluate_successWithErrorUnsupportedResponseType, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/EnsureUserInfoUpdatedAtValid_UnitTest.java` | testEvaluate_march2022Noninteger, env, setUp, testEvaluate_invalidPastYear1980, testEvaluate_notPresent, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExpectExpiredTokenErrorFromTokenEndpoint_UnitTest.java` | eventLog, env, tokenEndpointResponse, testEvaluate_ErrorFieldNotCorrect, testEvaluate_NoErrorField, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExpectServerDoesNotCallNotificationEndpointTwice_UnitTest.java` | setUp, testEvaluate, eventLog, env, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractAccessTokenFromTokenResponse_UnitTest.java` | ExtractAccessTokenFromTokenResponse_UnitTest, testEvaluate_valuePresent, env, cond, testEvaluate_valueMissing, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractAccountRequestIdFromAccountRequestsEndpointResponse_UnitTest.java` | env, testEvaluate_valuePresent, testEvaluate_valueMissing, endpointResponse, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractAuthorizationCodeFromAuthorizationResponse_UnitTest.java` | testEvaluate_valueMissing, testparamsMissing, ExtractAuthorizationCodeFromAuthorizationResponse_UnitTest, env, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractBrowserApiResponse_UnitTest.java` | eventLog, goodResponse, ExtractBrowserApiResponse_UnitTest, testEvaluate_goodResponse, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractClientNameFromStoredConfig_UnitTest.java` | env, cond, ExtractClientNameFromStoredConfig_UnitTest, testEvaluate_noClientNameInConfig, testEvaluate_ClientNameInConfig, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractExpiresInFromTokenEndpointResponse_UnitTest.java` | goodResponse, eventLog, badResponse, cond, testEvaluate_valueMissing, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractIdTokenFromTokenResponse_UnitTest.java` | eventLog, cond, setUp, badResponse, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractImplicitHashToCallbackResponse_UnitTest.java` | testEvaluate_noValues, setUp, eventLog, testEvaluate_onlyHash, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractInitialAccessTokenFromStoredConfig_UnitTest.java` | testEvaluate_InitialAccessTokenInConfig, setUp, testEvaluate_noInitialAccessTokenInConfig, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractMTLSCertificatesFromConfiguration_UnitTest.java` | testEvaluate_badCert, caPEM, testEvaluate_valuePresentPEM, eventLog, certPEM, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ExtractSHash_UnitTest.java` | testEvaluate_missingHash, addIdToken, testEvaluate_missingAlg, env, testEvaluate_missingIdToken, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrasilCreateConsentRequest_UnitTest.java` | providedPermissionIsUsed, env, expectsACPF, multipleProvidedPermissionsAreUsed, condition, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilAddConsentIdToClientScope_UnitTest.java` | setUp, eventLog, condition, errorsCorrectlyIfScopeMissing, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilConsentEndpointResponseValidatePermissions_UnitTest.java` | setUp, eventLog, grantedFewerThanRequested, FAPIBrazilConsentEndpointResponseValidatePermissions_UnitTest, condition, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilCreatePaymentConsentRequest_UnitTest.java` | eventLog, mustHavePayment, env, env, tryAndFail, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilExtractClientMTLSCertificateSubject_UnitTest.java` | testEvaluate_newStyle2022CertNoError, testEvaluate_newStyleCertNonAsciiNoError, cond, setUp, testEvaluate_valueMissing, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilSignPaymentConsentRequest_UnitTest.java` | env, testEvaluate_jwksMissing, AUD_VALUE, FAPIBrazilSignPaymentConsentRequest_UnitTest, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAAddAcrValuesToAuthorizationEndpointRequest_UnitTest.java` | acrValues, eventLog, testEvaluate_NoAcrValueInConfig, testEvaluate_validAcrValue, FAPICIBAAddAcrValuesToAuthorizationEndpointRequest_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAValidateIdTokenACRClaims_UnitTest.java` | testEvaluate_caseArrayBad, testEvaluate_caseArrayGood, testEvaluate_caseGoodEmpty, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAValidateIdTokenAuthRequestIdClaims_UnitTest.java` | testEvaluate_caseGood, testEvaluate_caseGoodEmpty, env, testEvaluate_caseBad, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPICIBAValidateRtHash_UnitTest.java` | setUp, testEvaluate_caseGood, eventLog, testEvaluate_caseRefreshTokenEmpty, FAPICIBAValidateRtHash_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIRWCheckDiscEndpointResponseTypesSupported_UnitTest.java` | testEvaluate_errorWithResponseTypes2Spaces, testEvaluate_errorWithResponseTypesSupportedIsNotArray, testEvaluate_errorWithResponseTypesTabFormat, env, testEvaluate_noError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIValidateIdTokenEncryptionAlg_UnitTest.java` | env, testEvaluate_noError, FAPIValidateIdTokenEncryptionAlg_UnitTest, cond, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIValidateRequestObjectIdTokenACRClaims_UnitTest.java` | testEvaluate_invalidAcrValues, testEvaluate_successWithValidAndInvalidAcrValues, testEvaluate_essentialFalse, testEvaluate_noErrorWithAcrValue, testEvaluate_missingAcrClaim, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FetchServerKeys_UnitTest.java` | testEvaluate_badResponse, env, eventLog, unsupportedJwksStr, testEvaluate_dynamic, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GenerateRS256ClientJWKs_UnitTest.java` | setup |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetDynamicServerConfiguration_UnitTest.java` | testEvaluate_noServer, testEvaluate_badResponse, GetDynamicServerConfiguration_UnitTest, eventLog, testEvaluate_discoveryUrlTakesPriority, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetResourceEndpointConfiguration_UnitTest.java` | eventLog, testEvaluate_valuePresent, testEvaluate_valueMissing, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetStaticClientConfiguration_UnitTest.java` | testEvaluate_valuePresent, client, testEvaluate_clientMissing, goodConfig, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/GetStaticServerConfiguration_UnitTest.java` | server, setUp, GetStaticServerConfiguration_UnitTest, badConfig_serverMissing, goodConfig, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/OIDCCCheckIdTokenSigningAlgValuesSupportedAlgNone_UnitTest.java` | cond, OIDCCCheckIdTokenSigningAlgValuesSupportedAlgNone_UnitTest, setUp, serverObj, testEvaluate_missingIdTokenSigningAlgValuesSupport, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/OIDCCCheckScopesSupportedContainScopeTest_UnitTest.java` | clientObj, testEvaluate_scopesSupportedIsNotJsonArray, cond, testEvaluate_missingScopesSupported, OIDCCCheckScopesSupportedContainScopeTest_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ParseVpTokenAsMdoc_UnitTest.java` | env, testEvaluate_noError, cond, setUp, ParseVpTokenAsMdoc_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ParseVpTokenAsSdJwt_UnitTest.java` | ParseVpTokenAsSdJwt_UnitTest, testEvaluate_noError, cond, env, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveAudFromRequestObject_UnitTest.java` | eventLog, RemoveAudFromRequestObject_UnitTest, env, testEvaluate_notPresentAudValue, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveExpFromRequestObject_UnitTest.java` | cond, RemoveExpFromRequestObject_UnitTest, eventLog, setUp, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveIatFromRequestObject_UnitTest.java` | testEvaluate_notPresentIatValue, cond, setUp, env, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveIssFromRequestObject_UnitTest.java` | setUp, eventLog, env, cond, RemoveIssFromRequestObject_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveJtiFromRequestObject_UnitTest.java` | env, cond, testEvaluate_notPresentJtiValue, eventLog, RemoveJtiFromRequestObject_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/RemoveNbfFromRequestObject_UnitTest.java` | env, cond, testEvaluate_notPresentNbfValue, setUp, RemoveNbfFromRequestObject_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ReorderGrantTypesInDynamicRegistrationRequest_UnitTest.java` | dynamicRegistrationRequest, ReorderGrantTypesInDynamicRegistrationRequest_UnitTest, eventLog, testEvaluate_noGrantTypes, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ReverseScopeOrderInAuthorizationEndpointRequest_UnitTest.java` | testEvaluateScopeEmpty, cond, eventLog, testEvaluateOnlyOneScope, requestId, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SerializeRequestObjectWithNullAlgorithm_UnitTest.java` | testEvaluate_valuesPresent, eventLog, env, requestObjectClaims, SerializeRequestObjectWithNullAlgorithm_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetAccountScopeOnTokenEndpointRequest_UnitTest.java` | setUp, env, testEvaluate, tokenEndpointRequest, SetAccountScopeOnTokenEndpointRequest_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseTypeFromEnvironment_UnitTest.java` | eventLog, testEvaluate_idToken, testEvaluate_code, SetAuthorizationEndpointRequestResponseTypeFromEnvironment_UnitTest, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetClientAuthenticationAudIssuerIdentifierToBackchannelAuthenticationEndpoint_UnitTest.java` | SetClientAuthenticationAudIssuerIdentifierToBackchannelAuthenticationEndpoint_UnitTest, eventLog, setUp, cond, claims, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetClientAuthenticationAudToBackchannelAuthenticationEndpoint_UnitTest.java` | SetClientAuthenticationAudToBackchannelAuthenticationEndpoint_UnitTest, setUp, cond, claims, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetClientAuthenticationAudTokenEndpointToBackchannelAuthenticationEndpoint_UnitTest.java` | env, cond, claims, setUp, SetClientAuthenticationAudTokenEndpointToBackchannelAuthenticationEndpoint_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetDpopAccessTokenHash_UnitTest.java` | SetDpopAccessTokenHash_UnitTest, setUp, testEvaluate, eventLog, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetPermissiveAcceptHeaderForResourceEndpointRequest_UnitTest.java` | SetPermissiveAcceptHeaderForResourceEndpointRequest_UnitTest, env, testEvaluate_noHeaders, eventLog, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SetUtf8JsonAcceptHeadersForResourceEndpointRequest_UnitTest.java` | expectedHeader, testEvaluate_noHeaders, SetUtf8JsonAcceptHeadersForResourceEndpointRequest_UnitTest, setUp, testEvaluate_replace, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignClientAuthenticationAssertion_UnitTest.java` | eventLog, octJwks, testEvaluate_rsa, setUp, testEvaluate_noClaims, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignDpopProof_UnitTest.java` | claims, testEvaluate_noJwks, env, testEvaluate_rsa, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignFakeIdToken_UnitTest.java` | env, jwks, idTokenClaims, eventLog, SignFakeIdToken_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/SignRequestObject_UnitTest.java` | setUp, SignRequestObject_UnitTest, eventLog, testEvaluate_valuesPresent, requestObjectClaims, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/StoreOriginalClientConfiguration_UnitTest.java` | testEvaluate_noClientConfig, eventLog, setUp, cond, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/UnregisterDynamicallyRegisteredClient_UnitTest.java` | UnregisterDynamicallyRegisteredClient_UnitTest, hoverfly, setUp, hoverfly, testEvaluate_noErrors, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateAuthenticationRequestIdExpiresIn_UnitTest.java` | env, testEvaluate_isNotNumber, cond, testEvaluate_morethanOneYear, testEvaluate_isGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateAuthenticationRequestIdInterval_UnitTest.java` | testEvaluate_isGood, cond, setUp, testEvaluate_isNotNumber, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateAuthenticationRequestId_UnitTest.java` | testEvaluate_isGood, setUp, testEvaluate_isEmpty, ValidateAuthenticationRequestId_UnitTest, testEvaluate_isBad, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateClientJWKsPrivatePart_UnitTest.java` | testEvaluate_missingJWKs, testEvaluate_ECKeyNoError, eventLog, testEvaluate_ECKeyErrorKeysNotMatch, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateClientJWKsPublicPart_UnitTest.java` | testEvaluate_RSAPublicKeyNoError, testEvaluate_missingJWKs, testEvaluate_ECKeyNoError, testEvaluate_missingN, client, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateClientPrivateKeysAreDifferent_UnitTest.java` | env, cond, testEvaluate, testEvaluate_sameKey, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateCredentialCnfJwkIsPublicKey_UnitTest.java` | eventLog, testEvaluate_noError, setUp, env, ValidateCredentialCnfJwkIsPublicKey_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateCredentialJWTIat_UnitTest.java` | env, testEvaluate_noError, ValidateCredentialJWTIat_UnitTest, setUp, testEvaluate_invalidIatPast, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorDescriptionFromTokenEndpointResponseError_UnitTest.java` | env, testEvaluate_ErrorDescriptionFieldInvalid, testEvaluate_ErrorDescriptionFieldValidWithTab, ValidateErrorDescriptionFromTokenEndpointResponseError_UnitTest, testEvaluate_ErrorDescriptionFieldValidWithCR, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorFromTokenEndpointResponseError_UnitTest.java` | tokenEndpointResponse, testEvaluate_ErrorFieldInvalid, setUp, env, testEvaluate_ErrorFieldEmpty, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorResponseFromBackchannelAuthenticationEndpoint_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateErrorUriFromTokenEndpointResponseError_UnitTest.java` | eventLog, testEvaluate_ErrorUriFieldValid, tokenEndpointResponse, cond, ValidateErrorUriFromTokenEndpointResponseError_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateExpiresIn_UnitTest.java` | ValidateExpiresIn_GoodInteger, ValidateExpiresIn_Zero, badStringNumeric, ValidateExpiresIn_BadStringAlpha, ValidateExpiresIn_BadStringNumeric, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstAcrValuesRequest_UnitTest.java` | cond, eventLog, testEvaluate_badMissing, setUp, testEvaluate_caseGood, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenACRClaimAgainstRequest_UnitTest.java` | testEvaluate_caseSingleGood, ValidateIdTokenACRClaimAgainstRequest_UnitTest, env, testEvaluate_caseGoodEmpty, testEvaluate_caseArrayBad, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenFromTokenResponseEncryption_UnitTest.java` | eventLog, setUp, testEvaluate_encryptedSingleMatchNoKidMatch, cond, testEvaluate_encryptedSingleMatchKidMatch, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenNotIncludeCHashAndSHash_UnitTest.java` | cond, testEvalutate_isGood, env, setUp, ValidateIdTokenNotIncludeCHashAndSHash_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdTokenSignature_UnitTest.java` | testEvaluate_wrongKeys, testEvaluate_noErrorWithKid3, testEvaluate_notFoundKeyWithKid, testEvaluate_foundKeyWithKidAndVerifyFailure, testEvaluate_missingToken, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateIdToken_UnitTest.java` | testEvaluate_allowableExpSkew, testEvaluate_noError, testEvaluate_invalidAuthTimePast, testEvaluate_acr, server, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateJARMExp_Recommendations_UnitTest.java` | eventLog, testEvaluate_tooLong, setUp, env, testEvaluate_tooShort, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateMTLSCertificatesAsX509_UnitTest.java` | key, testEvaluate_noError1, testEvaluate_noKey, testEvaluate_badCert, getCorrectOrderCaString, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateMTLSCertificatesHeader_UnitTest.java` | testEvaluate_keyPKCS8Valid, ca, certInvalid, testEvaluate_keyPKCS1Valid, testEvaluate_certPKCS8Valid, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateRefreshTokenNotRotated_UnitTest.java` | cond, setUp, testEvaluate_noExistingRefreshToken, eventLog, ValidateRefreshTokenNotRotated_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateSHash_UnitTest.java` | testEvaluate_missingAlg, testEvaluate_noError, testEvaluate_invalidAlg, testEvaluate_badHash, testEvaluate_missingIdToken, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateSdJwtKbSdHash_UnitTest.java` | setUp, env, testEvaluate_incorrectHash, cond, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateServerJWKs_UnitTest.java` | eventLog, ValidateServerJWKs_UnitTest, testEvaluate, testEvaluate_twoKeys, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/ValidateUserInfoStandardClaims_UnitTest.java` | testEvaluate_errorWithClaimsSourceIsNotJsonObject, testEvaluate_birthDateInvalid, testEvaluate_birthDateWithFormat_yyyyMMdd, testEvaluate_noErrorOnlySub, testEvaluate_errorWithClaimsNameIsNotJsonObject, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyIdTokenSubConsistentHybridFlow_UnitTest.java` | testEvaluate_missingToken, cond, eventLog, env, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyNewJwksHasNewSigningKey_UnitTest.java` | testSameKidDifferentPublicExponent, testOnlyKidChanged, testSameExponent, eventLog, testOneKeyNoRotation, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyNewJwksStillHasOldSigningKey_UnitTest.java` | cond, VerifyNewJwksStillHasOldSigningKey_UnitTest, testEvaluate, setUp, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyNoStateInAuthorizationResponse_UnitTest.java` | cond, responseWithoutState, VerifyNoStateInAuthorizationResponse_UnitTest, setUp, responseWithState, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyScopesReturnedInAuthorizationEndpointIdToken_UnitTest.java` | testEvaluate_claimsIsNotJsonObject, cond, authorizationEndpointIdToken, authorizationEndpointRequest, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/VerifyUserInfoAndIdTokenInAuthorizationEndpointSameSub_UnitTest.java` | eventLog, cond, setUp, idToken, VerifyUserInfoAndIdTokenInAuthorizationEndpointSameSub_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckCIBAServerConfiguration_UnitTest.java` | CheckCIBAServerConfiguration_UnitTest, testEvaluate_missingAuthorizationEndpoint, testEvaluate_missingIssuer, goodConfig, badConfigWithoutTokenEndpoint, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckDistinctKeyIdValueInServerJWKs_UnitTest.java` | testEvaluate_duplicateKeyId, setUp, CheckDistinctKeyIdValueInServerJWKs_UnitTest, cond, testEvaluate_keysIsNotArrayInServerJWKs, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckForKeyIdInServerJWKs_UnitTest.java` | cond, testEvaluate_noError, eventLog, testEvaluate_emptyKeyId, CheckForKeyIdInServerJWKs_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CheckServerConfiguration_UnitTest.java` | env, testEvaluate_missingIssuer, goodConfig, setUp, badConfigWithoutAuthorizationEndpoint, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/CreateRandomImplicitSubmitUrl_UnitTest.java` | eventLog, env, cond, testEvaluate_valuePresent, testEvaluate_valueMissing, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/EnsureIncomingTls12WithSecureCipherOrTls13_UnitTest.java` | cond, testEvaluate_wrong_tls11, setUp, testEvaluate_noErrorTls12, env, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/common/EnsureTLS12_WithFAPICiphers_UnitTest.java` | testEvaluate_noError, env, cond, setUp, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ClearAccessTokenFromRequest_UnitTest.java` | env, eventLog, cond, setUp, test_present, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/EnsureBearerAccessTokenNotInParams_UnitTest.java` | testEvaluate_hasToken, eventLog, testEvaluate_missingToken, setUp, EnsureBearerAccessTokenNotInParams_UnitTest, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ExtractFapiDateHeader_UnitTest.java` | test_noHeader, missingHeader, asciiFormat, noHeaders, badFormat, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ExtractFapiInteractionIdHeader_UnitTest.java` | env, noHeaders, test_good, setUp, test_alt, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/ExtractFapiIpAddressHeader_UnitTest.java` | missingHeader, cond, test_good6, good6Request, addr, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/FAPIBrazilGenerateNewPaymentInitiationResponse_UnitTest.java` | env, paymentsV4PayloadJson, setUp, FAPIBrazilGenerateNewPaymentInitiationResponse_UnitTest, eventLog, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/rs/OIDCCLoadUserInfoWithAggregatedClaims_UnitTest.java` | setUp, cond, env, OIDCCLoadUserInfoWithAggregatedClaims_UnitTest, eventLog |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/AddVerifiedClaimsFromUserinfoToAuthorizationEndpointRequest_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateElectronicRecordsSupportedInServerConfiguration_UnitTest.java` | testEvaluate_missing, eventLog, testEvaluate_notInEvidenceSupportedNotAnArray, cond, testEvaluate_notInEvidenceSupported, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateEvidenceSupportedInServerConfiguration_UnitTest.java` | ValidateEvidenceSupportedInServerConfiguration_UnitTest, cond, setUp, env, testEvaluate_noError, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsInUserinfoAgainstOPMetadata_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsInUserinfoResponseAgainstRequest_UnitTest.java` | setUp |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsResponseAgainstSchema_UnitTest.java` | testEvaluate_validateVerifiedClaimsSimple, eventLog, testEvaluate_validateVerifiedClaimsError, cond, setUp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/fapiciba/rp/BackchannelRequestRequestedExpiryIsAnInteger_UnitTest.java` | setup |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/logging/LogApi_UnitTest.java` | LogApi_UnitTest, setUp, createHtmlForTestLogs |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/openid/federation/CompareTrustChains_UnitTest.java` | firstTrustChain, AUD, it_does_not_throw_when_comparing_two_identical_trust_chains, secondTrustChain, exp, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/openid/federation/ValidateEntityMetadataClaims_UnitTest.java` | env, validateEntityStatementMetadataCond, test_with_invalid_entry_in_federation_entity_claim, validateFederationEntityMetadataCond, test_evaluate_happy_path, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/security/PathMatchingTest.java` | the_exclusion_pattern_does_not_exclude_paths_that_do_not_end_with_authorize, the_exclusion_pattern_excludes_paths_without_additional_directories, the_exclusion_pattern_does_not_exclude_paths_that_contain_authorize_as_a_proper_substring, patternWithExclusions, originalPattern, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/util/HoverflyUtil.java` | fieldName, formBodyFieldMatcher, value, HoverflyUtil, HoverflyUtil.<init> |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/util/JWTUtil_UnitTest.java` | JWTUtil_UnitTest, setUp, jwtStringToJsonObjectForEnvironment_ECDHES |

## Connected Communities

- **conformance-suite/src · Environment** (162 cross-edges)
- **conformance-suite/src · callAndContinueOnFailure** (18 cross-edges)
- **conformance-suite/src · testMappedKeys** (5 cross-edges)
- **conformance/condition · error** (3 cross-edges)
- **condition/client · success** (2 cross-edges)
- **conformance-suite/src · TestModuleHolder.<init>** (2 cross-edges)
- **openid/conformance · evaluate · CompareIdTokenClaims** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-205")
explore(operation:"context", task:"understand conformance-suite/src · execute", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
