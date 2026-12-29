---
name: gortex-conformance-suite-src-callandcontinueonfailure
description: "Work in the conformance-suite/src · callAndContinueOnFailure area — 1297 symbols across 629 files (74% cohesion)"
---

# conformance-suite/src · callAndContinueOnFailure

1297 symbols | 629 files | 74% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/Condition.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckForFAPIInteractionIdInResourceRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckForInvalidCharsInNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckForInvalidCharsInState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckNonceMaximumLength.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckStateLength.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureMatchingRedirectUriInRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureNumericRequestObjectClaimsAreNotNull.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureRedirectUriInRequestObjectMatchesOneOfClientRedirectUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureRequestObjectDoesNotContainRequestOrRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureRequestObjectDoesNotContainSubWithClientId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPI1AdvancedValidateRequestObjectNBFClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilExtractConsentRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilExtractPaymentInitiationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentConsentResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentInitiationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectExp.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectMediaType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/OIDCCValidateRequestObjectExp.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/RemoveAccessTokenExpiration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateFAPIInteractionIdInResourceRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateRequestObjectIat.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateRequestObjectSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/EnsureIdTokenEncryptedResponseAlgIsSetIfEncIsSet.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/EnsureRequestObjectEncryptionAlgIsSetIfEncIsSet.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/EnsureUserinfoEncryptedResponseAlgIsSetIfEncIsSet.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilEnsureJwksUriMatchesSoftwareJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilEnsureRedirectUrisMatchSoftwareRedirectUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilEnsureRegistrationRequestDoesNotIncludeJwks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateClientAuthenticationMethods.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateIdTokenSignedResponseAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateRequestObjectSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateSoftwareStatementIat.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateTokenEndpointAuthSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateUserinfoSignedResponseAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/OIDCCValidateClientRedirectUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientGrantTypes.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientLogoUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientPolicyUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientSubjectType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientTosUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientUris.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateDefaultMaxAge.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateIdTokenSignedResponseAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateInitiateLoginUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateRequestObjectSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateRequireAuthTime.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateTokenEndpointAuthSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateUserinfoSignedResponseAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/logout/EnsureBackChannelLogoutUriResponseStatusCodeIs400.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractCheckErrorFromTokenEndpointResponseError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractJsonUriIsValidAndHttps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractValidateHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractVerifyJweEncryption.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddPlainErrorResponseAsAuthorizationEndpointResponseForJARM.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddRedirectUriToClientConfigurationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddScopeToDynamicRegistrationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CDRRefreshTokenRequiredWhenSharingDurationRequested.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallClientConfigurationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallClientConfigurationEndpointAllowingTLSFailure.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallDynamicRegistrationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallDynamicRegistrationEndpointAllowingTLSFailure.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallPAREndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckAuthorizationResponseWhenResponseModeQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointErrorHttpStatus.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckCallbackHttpMethodIsPost.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientConfigurationAccessTokenFromClientConfigurationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientConfigurationAccessTokenFromClientConfigurationEndpointIsNotRotated.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientConfigurationUriFromClientConfigurationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientIdFromClientConfigurationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscBackchannelAuthorizationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscCheckSessionIframe.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndSessionEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAllEndpointsAreHttps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAuthorizationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointBackchannelAuthenticationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointDiscoveryUrl.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointIssuer.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRegistrationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestParameterSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestUriParameterSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscRequirePushedAuthorizationRequestsIsABoolean.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscRequirePushedAuthorizationRequestsNotSet.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDynamicRegistrationEndpointReturnedError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorDescriptionFromBackchannelAuthenticationEndpointContainsCRLFTAB.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromAuthorizationEndpointErrorInvalidRequestOrInvalidRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromAuthorizationEndpointIsOneThatRequiredAUserInterface.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromDynamicRegistrationEndpointIsInvalidClientMetadata.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromDynamicRegistrationEndpointIsInvalidRedirectUriOrInvalidClientMetadata.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromDynamicRegistrationEndpointIsInvalidSoftwareStatement.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromParEndpointResponseErrorInvalidClientOrInvalidRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidGrant.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidGrant.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForAccessTokenValue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForRefreshTokenValue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForSubjectInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForUnexpectedClaimsInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForUnexpectedParametersInPostLogoutRedirect.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIdTokenAuthTimeClaimPresentDueToMaxAge.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfAuthorizationEndpointError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfTokenEndpointResponseError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckMatchingCallbackParameters.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckNoClientIdFromClientConfigurationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckNoClientIdFromDynamicRegistrationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckPostLogoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckRedirectUrisFromClientConfigurationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckRegistrationClientEndpointContentType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckRegistrationClientEndpointContentTypeHttpStatus200.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckScopesFromDynamicRegistrationEndpointDoNotExceedRequestedScopes.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckStateInAuthorizationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTLSClientCertificateBoundAccessTokensTrue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus200.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus400.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus400or401.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatusIs400Allowing401ForInvalidClientError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointReturnedInvalidRequestGrantOrDPopProofError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointReturnedJsonContentType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateTokenEndpointRequestForAuthorizationCodeGrant.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/DetectWhetherErrorResponseIsInQueryOrFragment.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureAccessDeniedErrorFromAuthorizationEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureContentTypeJson.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureErrorFromAuthorizationEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureErrorTokenEndpointInvalidRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs400.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs400or401.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs401.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureIdTokenContainsKid.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureIdTokenDoesNotContainName.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureIdTokenDoesNotContainNonRequestedClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestObjectInvalidRequestUriOrAccessDeniedError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestObjectOrInvalidRequestUriError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestUriOrAccessDeniedError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestObjectError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestUriError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMemberValuesInClaimNameReferenceToMemberNamesInClaimSources.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenEntropy.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenLength.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeEntropy.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeLength.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenEntropy.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenLength.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARInvalidRequestError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARInvalidRequestObjectError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARInvalidRequestOrInvalidRequestObjectError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARUnsupportedResponseTypeOrInvalidRequestOrUnauthorizedClientError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureParHTTPError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureRefreshTokenContainsAllowedCharactersOnly.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsRefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureUnsupportedResponseTypeOrInvalidRequestError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureUserInfoContainsSub.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureUserInfoUpdatedAtValid.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectAccessDeniedErrorFromAuthorizationEndpointDueToUserRejectingRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectNoIdTokenInTokenResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectRequestObjectWithLongNonceErrorPage.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectRequestObjectWithLongStateErrorPage.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAccessTokenFromTokenResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAtHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAuthorizationCodeFromAuthorizationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAuthorizationEndpointResponseFromJARMResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractCHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractExpiresInFromTokenEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractIdTokenFromAuthorizationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractIdTokenFromTokenResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractJARMFromURLQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractMTLSCertificates2FromConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractRefreshTokenFromTokenResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractSHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractTLSTestValuesFromServerConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractUserInfoFromUserInfoEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDirectoryKeystore.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilRefreshTokenRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilValidateExpiresIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilValidateIdTokenSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilValidateRequestObjectIdTokenACRClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICIBAValidateRtHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIEnsureServerConfigurationDoesNotSupportRefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIValidateIdTokenEncryptionAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIValidateIdTokenSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIValidateRequestObjectIdTokenACRClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FapiBrazilVerifyRedirectUriContainedInSoftwareStatement.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/GenerateFakeMTLSCertificate.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/InvalidateSoftwareStatementSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectAuthCodeInUrlFragment.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectAuthCodeInUrlQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectErrorInUrlQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectNonJarmResponsesInUrlQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectStateInUrlQueryForHybridFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveMTLSCertificates.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ServerAllowedReusingAuthorizationCode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/UnregisterDynamicallyRegisteredClientExpectingFailure.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateAtHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateCHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorDescriptionFromBackchannelAuthenticationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorDescriptionFromTokenEndpointResponseError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorFromTokenEndpointResponseError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorResponseFromBackchannelAuthenticationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorUriFromBackchannelAuthenticationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorUriFromTokenEndpointResponseError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateExpiresIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenEncrypted.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenFromAuthorizationResponseEncryption.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenFromTokenResponseEncryption.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIssIfPresentInAuthorizationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMEncryptionAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMEncryptionEnc.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMExpRecommendations.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMFromURLQueryEncryption.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMSignatureUsingKid.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMSigningAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateLogoutTokenFromBackchannelLogoutRequestEncryption.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateMTLSCertificates2Header.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateRefreshTokenNotRotated.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateSHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateSuccessfulHybridResponseFromAuthorizationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateSuccessfulJARMResponseFromAuthorizationEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateUserInfoStandardClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyIdTokenSubConsistentHybridFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyNoSHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyNoStateInAuthorizationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyUserInfoAndIdTokenInAuthorizationEndpointSameSub.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyUserInfoAndIdTokenInTokenEndpointSameSub.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/CheckForBCP195InsecureFAPICiphers.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/DisallowInsecureCipher.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/DisallowTLS10.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/DisallowTLS11.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/EnsureTLS12WithFAPICiphers.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/CreateResourceEndpointDpopErrorResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/EnsureIncomingRequestContentTypeIsApplicationJwt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/EnsureIncomingRequestMethodIsPost.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractFapiDateHeader.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractFapiInteractionIdHeader.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractFapiIpAddressHeader.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractXIdempotencyKeyHeader.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureAuthorizationRequestScopesContainPayments.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureClientCredentialsScopeContainedConsents.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureClientCredentialsScopeContainedPayments.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureConsentRequestIssEqualsOrganizationId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureConsentRequestJtiIsUUIDv4.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsurePaymentInitiationRequestIssEqualsOrganizationId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsurePaymentInitiationRequestJtiIsUUIDv4.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilExtractCertificateSubjectFromIncomingMTLSCertifiate.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilExtractCertificateSubjectFromServerJwks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilFetchClientOrganizationJwksFromDirectory.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilGenerateNewPaymentInitiationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilGenerateNewPaymentsConsentResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidateConsentRequestIat.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidateJwtSignatureUsingOrganizationJwks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidatePaymentConsentRequestAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidatePaymentInitiationRequestAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidatePaymentInitiationRequestIat.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireBearerClientCredentialsAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/condition/client/EnsureUserinfoDoesNotContainVerifiedClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsInUserinfoResponseAgainstRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/AbstractEKYCTestWithOIDCCore.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCHappyPathTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCHappyPathTestEmptyObjects.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCHappyPathTestEssentialFalse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCRequestClaimWithRandomValueMustBeOmitted.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCRequestVerifiedClaimsOnlyInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCRequestVerifiedClaimsOnlyInUserinfo.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTestUserinfoContainsDataNotAdvertisedInOPMetadata.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTestUserinfoDefaults.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTestWithUserProvidedRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTooLongPurposeLeadsToInvalidRequestResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTooShortPurposeLeadsToInvalidRequestResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalAttemptReuseAuthorizationCode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalBrazilDCR.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalBrazilDCRMTLSIssue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalEnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalPerformTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinal.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalAttemptReuseAuthorizationCodeAfterOneSecond.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilClientDCRHappyPathTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRBadMTLS.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRClientDeletion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRHappyFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRHappyFlowVariant.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRHappyFlowVariant2.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidJwksByValue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidRegistrationAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidSoftwareStatementSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRNoMTLS.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRNoRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRNoSoftwareStatement.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRPaymentConsentRequestAudAsArray.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfig.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfigBadJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfigInvalidJwksByValue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfigInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilEnsureEncryptionRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalClientTestNoScopeInTokenEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationCodeIsBoundToClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutStateSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionInTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithExpIs5MinutesInPastFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithIssAudSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithNoSubFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithWrongAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientIdInTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureDifferentNonceInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureExpiredRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureMTLSHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureMatchingKeyInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRedirectUriInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRegisteredRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectSignatureAlgorithmIsNotNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithBadAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithExpOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithInvalidSignatureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithLongNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithLongState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithNbfOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNbfFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNonceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutRedirectUriFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutScopeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseModeQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseTypeCodeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureServerHandlesNonMatchingIntentId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureSignedClientAssertionWithRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureSignedRequestObjectWithRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARAttemptReuseRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARAttemptToUseExpiredRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePKCECodeVerifierRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePKCERequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePlainPKCERejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsureRequestUriIsBoundToClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARIncorrectPKCECodeVerifierRejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidAudienceInRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidHttpVerb.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectRequestUriInParAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalRefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalTestEssentialAcrScaClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalUserRejectsAuthentication.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2BrazilDCR.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2BrazilDCRMTLSIssue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2EnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2PerformTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2AttemptReuseAuthorizationCodeAfterOneSecond.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2AustraliaConnectIdTestClaimsParameterIdTokenIdentityClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilClientDCRHappyPathTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRBadMTLS.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRClientDeletion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRHappyFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRHappyFlowVariant.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRHappyFlowVariant2.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidJwksByValue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidRegistrationAccessToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidSoftwareStatementSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRNoMTLS.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRNoRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRNoSoftwareStatement.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfig.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfigBadJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfigInvalidJwksByValue.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfigInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureAuthorizationResponseWithInvalidMissingStateFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureAuthorizationResponseWithInvalidStateFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithExpiredExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithInvalidAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithInvalidIssFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithoutAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithoutIssFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestHappyPath.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestInvalidAuthorizationResponseIss.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestRemoveAuthorizationResponseIss.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestTokenEndpointResponseWithoutExpiresIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestTokenTypeCaseInsenstivity.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationCodeIsBoundToClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationRequestWithoutStateSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionInTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithExpIs5MinutesInPastFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithIssAudSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithNoSubFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithWrongAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientIdInTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentNonceInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentStateInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureExpiredRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureMatchingKeyInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureMismatchedDpopJktFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRedirectUriInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRegisteredRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithBadAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithExpOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithInvalidSignatureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithLongNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithLongState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbf8SecondsInTheFutureIsAccepted.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbfOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutNbfFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutRedirectUriFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureResponseTypeCodeIdTokenFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureServerHandlesNonMatchingIntentId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureSignedClientAssertionWithRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureSignedRequestObjectWithRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopJkt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopProofJkt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureUnsignedAuthorizationRequestWithoutUsingParFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureUnsignedRequestAtParEndpointFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2HappyFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARAttemptReuseRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARAttemptToUseExpiredRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREndpointAsArrayAudienceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREndpointAsAudienceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsureJWTClientAssertionWithIatNbf8SecondsInTheFutureIsAccepted.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsureJWTClientAssertionWithIatNbfOver60SecondsInTheFutureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePKCECodeVerifierRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePKCERequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePlainPKCERejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsureRequestUriIsBoundToClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARIncorrectPKCECodeVerifierRejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARRejectInvalidHttpVerb.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARRejectRequestUriInParAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARTokenEndpointAsAudienceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2RefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestClaimsParameterIdentityClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestEssentialAcrScaClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2UserRejectsAuthentication.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1EnsureSendingInvalidBackchannelAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1MultipleClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBABrazilDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureClientAssertionSignatureAlgorithmInBackchannelAuthorizationRequestIsRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureClientAssertionSignatureAlgorithmInTokenEndpointRequestIsRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureClientAssertionWithIssAudToTokenEndpointSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureDifferentClientIdAndIssuerInBackchannelAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureMTLSHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureRequestObjectSignatureAlgorithmIsRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWithoutClientAssertionInBackchannelAuthorizationRequestFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWithoutClientAssertionInTokenEndpointFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWrongAuthenticationRequestIdInTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWrongClientIdInBackchannelAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWrongClientIdInTokenEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1MultipleCallToTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1PingNotificationEndpointReturnsABody.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1RefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/AbstractFAPICIBAClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelExpiredIdTokenHintTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelInvalidIdTokenHintTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelResponseMissingAuthReqIdTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelUnknownUserIdTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientNoScopeInTokenEndpointResponseTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientPingWithInvalidBearerTokenTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientTokenAccessDeniedTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientTokenExpiredTokenTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2AttemptReuseAuthorizationCode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2EnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2PerformTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2ServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2AttemptReuseAuthorizationCodeAfterOneSecond.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2ClientTestIatIsWeekInPast.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationCodeIsBoundToClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutStateSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionInTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithExpIs5MinutesInPastFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithIssAudSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithNoSubFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithWrongAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientIdInTokenEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureDifferentNonceInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureExpiredRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureMTLSHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureMatchingKeyInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRedirectUriInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRegisteredRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithBadAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithInvalidSignatureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithLongNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithLongState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutNonceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutRedirectUriFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutScopeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseModeQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseTypeCodeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureServerHandlesNonMatchingIntentId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureSignedClientAssertionWithRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureSignedRequestObjectWithRS256Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARAttemptReuseRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARAttemptToUseExpiredRequestUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PAREnsureRequestUriIsBoundToClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidAudienceInRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidHttpVerb.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectRequestUriInParAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2RefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2TestEssentialAcrScaClaim.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2UserRejectsAuthentication.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCAuthCodeReuse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCDynamicRegistrationTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestUriServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCReturnedClaimsServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRpInitiatedLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCSameAuthTwiceServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCUserInfoTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLogin.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLoginNonHttps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBackChannelRpInitiatedLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBackchannelLogoutDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureClientAssertionWithIssAudSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRedirectUriInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFrontChannelRpInitiatedLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFrontchannelLogoutDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenUnsigned.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge1.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge10000.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriRegFrag.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshTokenRPKeyRotation.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRegistrationSectorBad.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRegistrationSectorUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriSignedRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCResponseTypeMissing.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogoutDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogoutNoState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeEmail.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerRotateKeys.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCSessionManagementDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCSessionManagementRpInitiatedLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostBody.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestDistributedClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestFormPostError.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryJwksUriKeys.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryOpenIDConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryWebfingerURL.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDynamicRegistration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientBackChannelLogoutTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientFrontChannelLogoutTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientLogoutTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutAlgNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutNoEvent.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWithNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongAlg.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongEvent.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongIssuer.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestFrontChannelLogoutRPInitiated.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogout.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestSessionManagement.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/AbstractOpenIDFederationTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/AppendSubToFederationEndpointUrl.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/CallEntityStatementEndpointAndReturnFullResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/CallFetchEndpointAndReturnFullResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/CallListEndpointAndReturnFullResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/EntityUtils.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ExtractFederationEntityMetadataUrls.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ExtractJWTFromFederationEndpointResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ExtractRegisteredClaimsFromFederationResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationCompareTrustChainToResolveTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationEnsureFetchWithInvalidSubFailsTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationEnsureFetchWithIssAsSubFailsTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationEntityConfigurationTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationListAndFetchTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateAbsenceOfAuthorityHints.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateDiscoveryMetadataSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateEntityStatementMetadata.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationResponseBasicClaimsSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationResponseSignatureSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationUrl.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/ConditionSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/PerformStandardIdTokenChecks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2verifier/AbstractVPID2VerifierTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2verifier/VPID2VerifierHappyFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/AbstractVPID2WalletTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentConsentResponse_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateCreateAccountRequestRequest_UnitTest.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilSignPaymentConsentRequest_UnitTest.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/Condition.java` | Condition, FAILURE, INFO, SUCCESS, ConditionResult, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckForFAPIInteractionIdInResourceRequest.java` | CheckForFAPIInteractionIdInResourceRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckForInvalidCharsInNonce.java` | CheckForInvalidCharsInNonce |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckForInvalidCharsInState.java` | CheckForInvalidCharsInState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckNonceMaximumLength.java` | CheckNonceMaximumLength |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckStateLength.java` | CheckStateLength |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureMatchingRedirectUriInRequestObject.java` | EnsureMatchingRedirectUriInRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureNumericRequestObjectClaimsAreNotNull.java` | EnsureNumericRequestObjectClaimsAreNotNull, numericClaimNames |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureRedirectUriInRequestObjectMatchesOneOfClientRedirectUris.java` | EnsureRedirectUriInRequestObjectMatchesOneOfClientRedirectUris |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureRequestObjectDoesNotContainRequestOrRequestUri.java` | EnsureRequestObjectDoesNotContainRequestOrRequestUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureRequestObjectDoesNotContainSubWithClientId.java` | EnsureRequestObjectDoesNotContainSubWithClientId |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPI1AdvancedValidateRequestObjectNBFClaim.java` | FAPI1AdvancedValidateRequestObjectNBFClaim, SIXTY_MINUTES, TIME_SKEW |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilExtractConsentRequest.java` | FAPIBrazilExtractConsentRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilExtractPaymentInitiationRequest.java` | FAPIBrazilExtractPaymentInitiationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentConsentResponse.java` | FAPIBrazilSignPaymentConsentResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentInitiationResponse.java` | FAPIBrazilSignPaymentInitiationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectExp.java` | FAPIValidateRequestObjectExp, timeSkewMillis, sixtyMinutesMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectMediaType.java` | FAPIValidateRequestObjectMediaType |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/FAPIValidateRequestObjectSigningAlg.java` | FAPIValidateRequestObjectSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/OIDCCValidateRequestObjectExp.java` | timeSkewMillis, OIDCCValidateRequestObjectExp |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/RemoveAccessTokenExpiration.java` | RemoveAccessTokenExpiration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateFAPIInteractionIdInResourceRequest.java` | ValidateFAPIInteractionIdInResourceRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateRequestObjectIat.java` | ValidateRequestObjectIat, timeSkewMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateRequestObjectSignature.java` | ValidateRequestObjectSignature |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/EnsureIdTokenEncryptedResponseAlgIsSetIfEncIsSet.java` | EnsureIdTokenEncryptedResponseAlgIsSetIfEncIsSet |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/EnsureRequestObjectEncryptionAlgIsSetIfEncIsSet.java` | EnsureRequestObjectEncryptionAlgIsSetIfEncIsSet |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/EnsureUserinfoEncryptedResponseAlgIsSetIfEncIsSet.java` | EnsureUserinfoEncryptedResponseAlgIsSetIfEncIsSet |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilEnsureJwksUriMatchesSoftwareJwksUri.java` | FAPIBrazilEnsureJwksUriMatchesSoftwareJwksUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilEnsureRedirectUrisMatchSoftwareRedirectUris.java` | FAPIBrazilEnsureRedirectUrisMatchSoftwareRedirectUris |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilEnsureRegistrationRequestDoesNotIncludeJwks.java` | FAPIBrazilEnsureRegistrationRequestDoesNotIncludeJwks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateClientAuthenticationMethods.java` | FAPIBrazilValidateClientAuthenticationMethods |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateIdTokenSignedResponseAlg.java` | FAPIBrazilValidateIdTokenSignedResponseAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateRequestObjectSigningAlg.java` | FAPIBrazilValidateRequestObjectSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateSoftwareStatementIat.java` | FAPIBrazilValidateSoftwareStatementIat, maxDuration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateTokenEndpointAuthSigningAlg.java` | FAPIBrazilValidateTokenEndpointAuthSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/FAPIBrazilValidateUserinfoSignedResponseAlg.java` | FAPIBrazilValidateUserinfoSignedResponseAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/OIDCCValidateClientRedirectUris.java` | OIDCCValidateClientRedirectUris |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientGrantTypes.java` | ValidateClientGrantTypes |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientLogoUris.java` | ValidateClientLogoUris |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientPolicyUris.java` | getMetadataName, ValidateClientPolicyUris |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientSubjectType.java` | ValidateClientSubjectType, ALLOWED_SUBJECT_TYPES |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientTosUris.java` | ValidateClientTosUris, getMetadataName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateClientUris.java` | getMetadataName, ValidateClientUris |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateDefaultMaxAge.java` | ValidateDefaultMaxAge |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateIdTokenSignedResponseAlg.java` | ValidateIdTokenSignedResponseAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateInitiateLoginUri.java` | ValidateInitiateLoginUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateRequestObjectSigningAlg.java` | ValidateRequestObjectSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateRequireAuthTime.java` | ValidateRequireAuthTime |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateTokenEndpointAuthSigningAlg.java` | ValidateTokenEndpointAuthSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/dynregistration/ValidateUserinfoSignedResponseAlg.java` | ValidateUserinfoSignedResponseAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/logout/EnsureBackChannelLogoutUriResponseStatusCodeIs400.java` | EnsureBackChannelLogoutUriResponseStatusCodeIs400 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractCheckErrorFromTokenEndpointResponseError.java` | AbstractCheckErrorFromTokenEndpointResponseError, getResponseKey |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractJsonUriIsValidAndHttps.java` | extractedUrl, errorMessageNotJsonPrimitive, errorMessageInvalidURL, ServerValue, AbstractJsonUriIsValidAndHttps, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractValidateHash.java` | AbstractValidateHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractVerifyJweEncryption.java` | AbstractVerifyJweEncryption |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddPlainErrorResponseAsAuthorizationEndpointResponseForJARM.java` | AddPlainErrorResponseAsAuthorizationEndpointResponseForJARM |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddRedirectUriToClientConfigurationRequest.java` | AddRedirectUriToClientConfigurationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddScopeToDynamicRegistrationRequest.java` | AddScopeToDynamicRegistrationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CDRRefreshTokenRequiredWhenSharingDurationRequested.java` | CDRRefreshTokenRequiredWhenSharingDurationRequested |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallClientConfigurationEndpoint.java` | hasError, CallClientConfigurationEndpoint, response |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallClientConfigurationEndpointAllowingTLSFailure.java` | CallClientConfigurationEndpointAllowingTLSFailure, RESPONSE_SSL_ERROR_KEY, allowJsonParseFailure |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallDynamicRegistrationEndpoint.java` | CallDynamicRegistrationEndpoint, hasError, response |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallDynamicRegistrationEndpointAllowingTLSFailure.java` | allowJsonParseFailure, CallDynamicRegistrationEndpointAllowingTLSFailure, RESPONSE_SSL_ERROR_KEY |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallPAREndpoint.java` | HTTP_METHOD_KEY, response, RESPONSE_KEY, CallPAREndpoint, hasError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CallTokenEndpointAllowingTLSFailure.java` | CallTokenEndpointAllowingTLSFailure |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckAuthorizationResponseWhenResponseModeQuery.java` | CheckAuthorizationResponseWhenResponseModeQuery |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckBackchannelAuthenticationEndpointErrorHttpStatus.java` | CheckBackchannelAuthenticationEndpointErrorHttpStatus |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckCallbackContentTypeIsFormUrlEncoded.java` | CheckCallbackContentTypeIsFormUrlEncoded |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckCallbackHttpMethodIsPost.java` | CheckCallbackHttpMethodIsPost |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientConfigurationAccessTokenFromClientConfigurationEndpoint.java` | CheckClientConfigurationAccessTokenFromClientConfigurationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientConfigurationAccessTokenFromClientConfigurationEndpointIsNotRotated.java` | CheckClientConfigurationAccessTokenFromClientConfigurationEndpointIsNotRotated |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientConfigurationUriFromClientConfigurationEndpoint.java` | CheckClientConfigurationUriFromClientConfigurationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckClientIdFromClientConfigurationEndpoint.java` | CheckClientIdFromClientConfigurationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscBackchannelAuthorizationEndpoint.java` | CheckDiscBackchannelAuthorizationEndpoint, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscCheckSessionIframe.java` | environmentVariable, CheckDiscCheckSessionIframe |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndSessionEndpoint.java` | environmentVariable, CheckDiscEndSessionEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAllEndpointsAreHttps.java` | CheckDiscEndpointAllEndpointsAreHttps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAuthorizationEndpoint.java` | environmentVariable, CheckDiscEndpointAuthorizationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointBackchannelAuthenticationEndpoint.java` | CheckDiscEndpointBackchannelAuthenticationEndpoint, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointDiscoveryUrl.java` | errorMessageNotJsonPrimitive, errorMessageInvalidURL, environmentVariable, requiredProtocol, environmentBaseObject, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointIssuer.java` | CheckDiscEndpointIssuer |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRegistrationEndpoint.java` | environmentVariable, CheckDiscEndpointRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestParameterSupported.java` | requiredValue, CheckDiscEndpointRequestParameterSupported, defaultValue, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestUriParameterSupported.java` | CheckDiscEndpointRequestUriParameterSupported, defaultValue, environmentVariable, requiredValue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointTokenEndpoint.java` | CheckDiscEndpointTokenEndpoint, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscRequirePushedAuthorizationRequestsIsABoolean.java` | discoveryKey, CheckDiscRequirePushedAuthorizationRequestsIsABoolean |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscRequirePushedAuthorizationRequestsNotSet.java` | discoveryKey, CheckDiscRequirePushedAuthorizationRequestsNotSet |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDynamicRegistrationEndpointReturnedError.java` | CheckDynamicRegistrationEndpointReturnedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorDescriptionFromBackchannelAuthenticationEndpointContainsCRLFTAB.java` | CheckErrorDescriptionFromBackchannelAuthenticationEndpointContainsCRLFTAB |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB.java` | CheckErrorDescriptionFromTokenEndpointResponseErrorContainsCRLFTAB |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromAuthorizationEndpointErrorInvalidRequestOrInvalidRequestObject.java` | EXPECTED_VALUES, CheckErrorFromAuthorizationEndpointErrorInvalidRequestOrInvalidRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromAuthorizationEndpointIsOneThatRequiredAUserInterface.java` | CheckErrorFromAuthorizationEndpointIsOneThatRequiredAUserInterface, EXPECTED_VALUES |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromBackchannelAuthenticationEndpointError.java` | EXPECTED_VALUES, CheckErrorFromBackchannelAuthenticationEndpointError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromDynamicRegistrationEndpointIsInvalidClientMetadata.java` | getPermittedErrors, CheckErrorFromDynamicRegistrationEndpointIsInvalidClientMetadata |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromDynamicRegistrationEndpointIsInvalidRedirectUriOrInvalidClientMetadata.java` | CheckErrorFromDynamicRegistrationEndpointIsInvalidRedirectUriOrInvalidClientMetadata, getPermittedErrors |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromDynamicRegistrationEndpointIsInvalidSoftwareStatement.java` | CheckErrorFromDynamicRegistrationEndpointIsInvalidSoftwareStatement, getPermittedErrors |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromParEndpointResponseErrorInvalidClientOrInvalidRequest.java` | CheckErrorFromParEndpointResponseErrorInvalidClientOrInvalidRequest, getExpectedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClient.java` | getExpectedError, CheckErrorFromTokenEndpointResponseErrorInvalidClient |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidGrant.java` | CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidGrant, getExpectedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidRequest.java` | CheckErrorFromTokenEndpointResponseErrorInvalidClientOrInvalidRequest, getExpectedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckErrorFromTokenEndpointResponseErrorInvalidGrant.java` | getExpectedError, CheckErrorFromTokenEndpointResponseErrorInvalidGrant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForAccessTokenValue.java` | CheckForAccessTokenValue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForRefreshTokenValue.java` | CheckForRefreshTokenValue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForSubjectInIdToken.java` | CheckForSubjectInIdToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForUnexpectedClaimsInIdToken.java` | CheckForUnexpectedClaimsInIdToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint.java` | CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint, expectDummy1Dummy2Key, EXPECTED_PARAMS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckForUnexpectedParametersInPostLogoutRedirect.java` | EXPECTED_PARAMS, CheckForUnexpectedParametersInPostLogoutRedirect |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIdTokenAuthTimeClaimPresentDueToMaxAge.java` | CLAIM_AUTH_TIME, CheckIdTokenAuthTimeClaimPresentDueToMaxAge |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfAuthorizationEndpointError.java` | CheckIfAuthorizationEndpointError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfTokenEndpointResponseError.java` | CheckIfTokenEndpointResponseError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckJwksUri.java` | CheckJwksUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckMatchingCallbackParameters.java` | CheckMatchingCallbackParameters |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckNoClientIdFromClientConfigurationEndpoint.java` | CheckNoClientIdFromClientConfigurationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckNoClientIdFromDynamicRegistrationEndpoint.java` | CheckNoClientIdFromDynamicRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckPostLogoutState.java` | CheckPostLogoutState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckRedirectUrisFromClientConfigurationEndpoint.java` | CheckRedirectUrisFromClientConfigurationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckRegistrationClientEndpointContentType.java` | CheckRegistrationClientEndpointContentType |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckRegistrationClientEndpointContentTypeHttpStatus200.java` | CheckRegistrationClientEndpointContentTypeHttpStatus200 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckScopesFromDynamicRegistrationEndpointDoNotExceedRequestedScopes.java` | CheckScopesFromDynamicRegistrationEndpointDoNotExceedRequestedScopes |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckStateInAuthorizationResponse.java` | CheckStateInAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTLSClientCertificateBoundAccessTokensTrue.java` | CheckTLSClientCertificateBoundAccessTokensTrue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus200.java` | CheckTokenEndpointHttpStatus200, getExpectedHttpStatus |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus400.java` | CheckTokenEndpointHttpStatus400, getExpectedHttpStatus |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatus400or401.java` | CheckTokenEndpointHttpStatus400or401 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointHttpStatusIs400Allowing401ForInvalidClientError.java` | CheckTokenEndpointHttpStatusIs400Allowing401ForInvalidClientError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointReturnedInvalidRequestGrantOrDPopProofError.java` | getErrorStatusMap, CheckTokenEndpointReturnedInvalidRequestGrantOrDPopProofError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckTokenEndpointReturnedJsonContentType.java` | CheckTokenEndpointReturnedJsonContentType, tokenEndpointResponseWasJsonKey |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateTokenEndpointRequestForAuthorizationCodeGrant.java` | CreateTokenEndpointRequestForAuthorizationCodeGrant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/DetectWhetherErrorResponseIsInQueryOrFragment.java` | DetectWhetherErrorResponseIsInQueryOrFragment |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureAccessDeniedErrorFromAuthorizationEndpointResponse.java` | getExpectedError, EnsureAccessDeniedErrorFromAuthorizationEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureContentTypeJson.java` | EnsureContentTypeJson, endpointResponseWasJsonKey |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureErrorFromAuthorizationEndpointResponse.java` | EnsureErrorFromAuthorizationEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureErrorTokenEndpointInvalidRequest.java` | getExpectedError, EnsureErrorTokenEndpointInvalidRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs400.java` | EnsureHttpStatusCodeIs400, getExpectedStatusCode |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs400or401.java` | EnsureHttpStatusCodeIs400or401 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureHttpStatusCodeIs401.java` | getExpectedStatusCode, EnsureHttpStatusCodeIs401 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureIdTokenContainsKid.java` | EnsureIdTokenContainsKid |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureIdTokenDoesNotContainName.java` | EnsureIdTokenDoesNotContainName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureIdTokenDoesNotContainNonRequestedClaims.java` | idTokenValidClaims, EnsureIdTokenDoesNotContainNonRequestedClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestError.java` | EnsureInvalidRequestError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestObjectInvalidRequestUriOrAccessDeniedError.java` | PERMITTED_ERRORS, EnsureInvalidRequestInvalidRequestObjectInvalidRequestUriOrAccessDeniedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestObjectOrInvalidRequestUriError.java` | EnsureInvalidRequestInvalidRequestObjectOrInvalidRequestUriError, getPermittedErrors |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestInvalidRequestUriOrAccessDeniedError.java` | PERMITTED_ERRORS, EnsureInvalidRequestInvalidRequestUriOrAccessDeniedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestObjectError.java` | getExpectedError, EnsureInvalidRequestObjectError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureInvalidRequestUriError.java` | EnsureInvalidRequestUriError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMemberValuesInClaimNameReferenceToMemberNamesInClaimSources.java` | EnsureMemberValuesInClaimNameReferenceToMemberNamesInClaimSources |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenEntropy.java` | EnsureMinimumAccessTokenEntropy, requiredEntropy |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAccessTokenLength.java` | EnsureMinimumAccessTokenLength, requiredLength |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeEntropy.java` | EnsureMinimumAuthorizationCodeEntropy, requiredEntropy |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumAuthorizationCodeLength.java` | EnsureMinimumAuthorizationCodeLength, requiredLength |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenEntropy.java` | requiredEntropy, EnsureMinimumRefreshTokenEntropy |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureMinimumRefreshTokenLength.java` | EnsureMinimumRefreshTokenLength, requiredLength |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARInvalidRequestError.java` | EnsurePARInvalidRequestError, getExpectedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARInvalidRequestObjectError.java` | HTTP_INVALID_REQUEST_OBJECT, EnsurePARInvalidRequestObjectError, getExpectedError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARInvalidRequestOrInvalidRequestObjectError.java` | getExpectedError, EnsurePARInvalidRequestOrInvalidRequestObjectError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePARUnsupportedResponseTypeOrInvalidRequestOrUnauthorizedClientError.java` | getExpectedError, EnsurePARUnsupportedResponseTypeOrInvalidRequestOrUnauthorizedClientError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureParHTTPError.java` | EnsureParHTTPError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureRefreshTokenContainsAllowedCharactersOnly.java` | VSCHAR_PATTERN, EnsureRefreshTokenContainsAllowedCharactersOnly |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsRefreshToken.java` | EnsureServerConfigurationSupportsRefreshToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureUnsupportedResponseTypeOrInvalidRequestError.java` | PERMITTED_ERRORS, EnsureUnsupportedResponseTypeOrInvalidRequestError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureUserInfoContainsSub.java` | EnsureUserInfoContainsSub |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureUserInfoUpdatedAtValid.java` | location, EnsureUserInfoUpdatedAtValid |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectAccessDeniedErrorFromAuthorizationEndpointDueToUserRejectingRequest.java` | ExpectAccessDeniedErrorFromAuthorizationEndpointDueToUserRejectingRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectNoIdTokenInTokenResponse.java` | ExpectNoIdTokenInTokenResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectRequestObjectWithLongNonceErrorPage.java` | ExpectRequestObjectWithLongNonceErrorPage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExpectRequestObjectWithLongStateErrorPage.java` | ExpectRequestObjectWithLongStateErrorPage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAccessTokenFromTokenResponse.java` | ExtractAccessTokenFromTokenResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAtHash.java` | ExtractAtHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAuthorizationCodeFromAuthorizationResponse.java` | ExtractAuthorizationCodeFromAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractAuthorizationEndpointResponseFromJARMResponse.java` | ExtractAuthorizationEndpointResponseFromJARMResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractCHash.java` | ExtractCHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractExpiresInFromTokenEndpointResponse.java` | ExtractExpiresInFromTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractHash.java` | ExtractHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractIdTokenFromAuthorizationResponse.java` | ExtractIdTokenFromAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractIdTokenFromTokenResponse.java` | ExtractIdTokenFromTokenResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractJARMFromURLQuery.java` | ExtractJARMFromURLQuery |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractMTLSCertificates2FromConfiguration.java` | ExtractMTLSCertificates2FromConfiguration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractRefreshTokenFromTokenResponse.java` | ExtractRefreshTokenFromTokenResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractSHash.java` | ExtractSHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractTLSTestValuesFromServerConfiguration.java` | ExtractTLSTestValuesFromServerConfiguration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ExtractUserInfoFromUserInfoEndpointResponse.java` | ExtractUserInfoFromUserInfoEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDirectoryKeystore.java` | BRAZIL_DIRECTORY_KEYSTORE, FAPIBrazilCheckDirectoryKeystore |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilRefreshTokenRequired.java` | FAPIBrazilRefreshTokenRequired |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilValidateExpiresIn.java` | FAPIBrazilValidateExpiresIn |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilValidateIdTokenSigningAlg.java` | FAPIBrazilValidateIdTokenSigningAlg, getPermitted |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilValidateRequestObjectIdTokenACRClaims.java` | FAPIBrazilValidateRequestObjectIdTokenACRClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICIBAValidateRtHash.java` | FAPICIBAValidateRtHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIEnsureServerConfigurationDoesNotSupportRefreshToken.java` | FAPIEnsureServerConfigurationDoesNotSupportRefreshToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIValidateIdTokenEncryptionAlg.java` | FAPIValidateIdTokenEncryptionAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIValidateIdTokenSigningAlg.java` | getPermitted, FAPIValidateIdTokenSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIValidateRequestObjectIdTokenACRClaims.java` | FAPIValidateRequestObjectIdTokenACRClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FapiBrazilVerifyRedirectUriContainedInSoftwareStatement.java` | FapiBrazilVerifyRedirectUriContainedInSoftwareStatement |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/GenerateFakeMTLSCertificate.java` | clientCertOidsNeverToCopy, GenerateFakeMTLSCertificate, OID_AUTHORITY_KEY_IDENTIFIER, OID_SUBJECT_KEY_IDENTIFIER |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/InvalidateSoftwareStatementSignature.java` | InvalidateSoftwareStatementSignature |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectAuthCodeInUrlFragment.java` | RejectAuthCodeInUrlFragment |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectAuthCodeInUrlQuery.java` | RejectAuthCodeInUrlQuery |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectErrorInUrlQuery.java` | RejectErrorInUrlQuery |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectNonJarmResponsesInUrlQuery.java` | RejectNonJarmResponsesInUrlQuery |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RejectStateInUrlQueryForHybridFlow.java` | RejectStateInUrlQueryForHybridFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveMTLSCertificates.java` | RemoveMTLSCertificates |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ServerAllowedReusingAuthorizationCode.java` | ServerAllowedReusingAuthorizationCode |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/UnregisterDynamicallyRegisteredClientExpectingFailure.java` | hasError, UnregisterDynamicallyRegisteredClientExpectingFailure, response |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateAtHash.java` | ValidateAtHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateCHash.java` | ValidateCHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorDescriptionFromBackchannelAuthenticationEndpoint.java` | ValidateErrorDescriptionFromBackchannelAuthenticationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorDescriptionFromTokenEndpointResponseError.java` | ValidateErrorDescriptionFromTokenEndpointResponseError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorFromTokenEndpointResponseError.java` | ValidateErrorFromTokenEndpointResponseError, ERROR_FIELD_PATTERN_VALID |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorResponseFromBackchannelAuthenticationEndpoint.java` | ValidateErrorResponseFromBackchannelAuthenticationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorUriFromBackchannelAuthenticationEndpoint.java` | ValidateErrorUriFromBackchannelAuthenticationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateErrorUriFromTokenEndpointResponseError.java` | ValidateErrorUriFromTokenEndpointResponseError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateExpiresIn.java` | ValidateExpiresIn |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenEncrypted.java` | ValidateIdTokenEncrypted |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenFromAuthorizationResponseEncryption.java` | ValidateIdTokenFromAuthorizationResponseEncryption |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenFromTokenResponseEncryption.java` | ValidateIdTokenFromTokenResponseEncryption |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIdTokenNonce.java` | ValidateIdTokenNonce |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateIssIfPresentInAuthorizationResponse.java` | ValidateIssIfPresentInAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMEncryptionAlg.java` | ValidateJARMEncryptionAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMEncryptionEnc.java` | ValidateJARMEncryptionEnc |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMExpRecommendations.java` | ValidateJARMExpRecommendations, timeSkewMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMFromURLQueryEncryption.java` | ValidateJARMFromURLQueryEncryption |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMResponse.java` | ValidateJARMResponse, timeSkewMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMSignatureUsingKid.java` | ValidateJARMSignatureUsingKid |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateJARMSigningAlg.java` | ValidateJARMSigningAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateLogoutTokenFromBackchannelLogoutRequestEncryption.java` | ValidateLogoutTokenFromBackchannelLogoutRequestEncryption |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateMTLSCertificates2Header.java` | ValidateMTLSCertificates2Header |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateRefreshTokenNotRotated.java` | ValidateRefreshTokenNotRotated |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateSHash.java` | ValidateSHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateSuccessfulHybridResponseFromAuthorizationEndpoint.java` | getExpectedParams, ValidateSuccessfulHybridResponseFromAuthorizationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateSuccessfulJARMResponseFromAuthorizationEndpoint.java` | getExpectedParams, ValidateSuccessfulJARMResponseFromAuthorizationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ValidateUserInfoStandardClaims.java` | ValidateUserInfoStandardClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyIdTokenSubConsistentHybridFlow.java` | VerifyIdTokenSubConsistentHybridFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyNoSHash.java` | VerifyNoSHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyNoStateInAuthorizationResponse.java` | VerifyNoStateInAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyUserInfoAndIdTokenInAuthorizationEndpointSameSub.java` | getIdTokenKey, VerifyUserInfoAndIdTokenInAuthorizationEndpointSameSub |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/VerifyUserInfoAndIdTokenInTokenEndpointSameSub.java` | VerifyUserInfoAndIdTokenInTokenEndpointSameSub, getIdTokenKey |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/CheckForBCP195InsecureFAPICiphers.java` | CheckForBCP195InsecureFAPICiphers, INSECURE_CIPHERS, getInsecureCiphers, getProtocolVersion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/DisallowInsecureCipher.java` | CIPHER_NAMES, getProtocolVersion, DisallowInsecureCipher, getInsecureCiphers, ALLOWED_CIPHERS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/DisallowTLS10.java` | DisallowTLS10, getProtocolVersion, getDisallowedProtocol |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/DisallowTLS11.java` | DisallowTLS11, getDisallowedProtocol, getProtocolVersion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/common/EnsureTLS12WithFAPICiphers.java` | EnsureTLS12WithFAPICiphers |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/CreateResourceEndpointDpopErrorResponse.java` | CreateResourceEndpointDpopErrorResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/EnsureIncomingRequestContentTypeIsApplicationJwt.java` | EnsureIncomingRequestContentTypeIsApplicationJwt |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/EnsureIncomingRequestMethodIsPost.java` | EnsureIncomingRequestMethodIsPost |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractFapiDateHeader.java` | ExtractFapiDateHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractFapiInteractionIdHeader.java` | ExtractFapiInteractionIdHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractFapiIpAddressHeader.java` | ExtractFapiIpAddressHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/ExtractXIdempotencyKeyHeader.java` | ExtractXIdempotencyKeyHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureAuthorizationRequestScopesContainPayments.java` | FAPIBrazilEnsureAuthorizationRequestScopesContainPayments |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureClientCredentialsScopeContainedConsents.java` | FAPIBrazilEnsureClientCredentialsScopeContainedConsents |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureClientCredentialsScopeContainedPayments.java` | FAPIBrazilEnsureClientCredentialsScopeContainedPayments |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureConsentRequestIssEqualsOrganizationId.java` | FAPIBrazilEnsureConsentRequestIssEqualsOrganizationId |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsureConsentRequestJtiIsUUIDv4.java` | FAPIBrazilEnsureConsentRequestJtiIsUUIDv4 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsurePaymentInitiationRequestIssEqualsOrganizationId.java` | FAPIBrazilEnsurePaymentInitiationRequestIssEqualsOrganizationId |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilEnsurePaymentInitiationRequestJtiIsUUIDv4.java` | FAPIBrazilEnsurePaymentInitiationRequestJtiIsUUIDv4 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilExtractCertificateSubjectFromIncomingMTLSCertifiate.java` | FAPIBrazilExtractCertificateSubjectFromIncomingMTLSCertifiate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilExtractCertificateSubjectFromServerJwks.java` | FAPIBrazilExtractCertificateSubjectFromServerJwks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilFetchClientOrganizationJwksFromDirectory.java` | FAPIBrazilFetchClientOrganizationJwksFromDirectory |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilGenerateNewPaymentInitiationResponse.java` | FAPIBrazilGenerateNewPaymentInitiationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilGenerateNewPaymentsConsentResponse.java` | FAPIBrazilGenerateNewPaymentsConsentResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidateConsentRequestIat.java` | FAPIBrazilValidateConsentRequestIat, timeSkewMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidateJwtSignatureUsingOrganizationJwks.java` | FAPIBrazilValidateJwtSignatureUsingOrganizationJwks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidatePaymentConsentRequestAud.java` | FAPIBrazilValidatePaymentConsentRequestAud |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidatePaymentInitiationRequestAud.java` | FAPIBrazilValidatePaymentInitiationRequestAud |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/FAPIBrazilValidatePaymentInitiationRequestIat.java` | timeSkewMillis, FAPIBrazilValidatePaymentInitiationRequestIat |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/rs/RequireBearerClientCredentialsAccessToken.java` | RequireBearerClientCredentialsAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/condition/client/EnsureUserinfoDoesNotContainVerifiedClaims.java` | EnsureUserinfoDoesNotContainVerifiedClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/condition/client/ValidateVerifiedClaimsInUserinfoResponseAgainstRequest.java` | ValidateVerifiedClaimsInUserinfoResponseAgainstRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/AbstractEKYCTestWithOIDCCore.java` | AbstractEKYCTestWithOIDCCore, validateQes, validateIdDocument, processVerifiedClaimsInIdToken, validateUserinfoVerifiedClaimsAgainstRequested, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCHappyPathTest.java` | validateElectronicRecordsSupportedInServerConfiguration, EKYCHappyPathTest, validateDocumentsVerificationMethodsSupportedInServerConfiguration, onConfigure, validateDocumentsMethodsSupportedInServerConfiguration, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCHappyPathTestEmptyObjects.java` | EKYCHappyPathTestEmptyObjects, addVerifiedClaimsToAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCHappyPathTestEssentialFalse.java` | addVerifiedClaimsToAuthorizationRequest, EKYCHappyPathTestEssentialFalse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCRequestClaimWithRandomValueMustBeOmitted.java` | performIdTokenValidation, processVerifiedClaimsInIdToken, EKYCRequestClaimWithRandomValueMustBeOmitted, requestProtectedResource |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCRequestVerifiedClaimsOnlyInIdToken.java` | processVerifiedClaimsInUserinfo, EKYCRequestVerifiedClaimsOnlyInIdToken, addVerifiedClaimsToAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCRequestVerifiedClaimsOnlyInUserinfo.java` | EKYCRequestVerifiedClaimsOnlyInUserinfo, addVerifiedClaimsToAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTestUserinfoContainsDataNotAdvertisedInOPMetadata.java` | processVerifiedClaimsInUserinfo, EKYCTestUserinfoContainsDataNotAdvertisedInOPMetadata, processVerifiedClaimsInIdToken, validateUserinfoVerifiedClaimsAgainstRequested, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTestUserinfoDefaults.java` | processVerifiedClaimsInIdToken, addVerifiedClaimsToAuthorizationRequest, EKYCTestUserinfoDefaults, validateUserinfoVerifiedClaimsAgainstRequested |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTestWithUserProvidedRequest.java` | addVerifiedClaimsToAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTooLongPurposeLeadsToInvalidRequestResponse.java` | EKYCTooLongPurposeLeadsToInvalidRequestResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/test/oidccore/EKYCTooShortPurposeLeadsToInvalidRequestResponse.java` | EKYCTooShortPurposeLeadsToInvalidRequestResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalAttemptReuseAuthorizationCode.java` | verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalBrazilDCR.java` | onPostAuthorizationFlowComplete, deleteClient, getClientDetails, validateSsa |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalBrazilDCRMTLSIssue.java` | mapToWrongMTLS, callRegistrationEndpoint, AbstractFAPI1AdvancedFinalBrazilDCRMTLSIssue, setupResourceEndpoint, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalClientTest.java` | requestId, useClientCredentialsAccessToken, brazilHandleNewPaymentInitiationRequest, validateRequestObjectCommonChecks, encryptJARMResponse, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalEnsureRequestObjectWithoutState.java` | handleSuccessfulAuthorizationEndpointResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalPerformTokenEndpoint.java` | AbstractFAPI1AdvancedFinalPerformTokenEndpoint, performPostAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalServerTestModule.java` | configureClient, performIdTokenValidation, onAuthorizationCallbackResponse, handleSuccessfulAuthorizationEndpointResponse, createAuthorizationCodeRequest, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinal.java` | checkEndpointTLS, onPostAuthorizationFlowComplete, config, onConfigure, baseUrl |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalAttemptReuseAuthorizationCodeAfterOneSecond.java` | verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilClientDCRHappyPathTest.java` | validateRedirectUriInRequestObject, validateClientRegistrationMetadata, onConfigurationCompleted, validateClientRegistrationBrazilSpecificChecks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRBadMTLS.java` | FAPI1AdvancedFinalBrazilDCRBadMTLS, mapToWrongMTLS, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRClientDeletion.java` | start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRHappyFlow.java` | baseUrl, onConfigure, config |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRHappyFlowVariant.java` | callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRHappyFlowVariant2.java` | callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidJwksByValue.java` | start, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidJwksUri.java` | start, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidRedirectUri.java` | start, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidRegistrationAccessToken.java` | start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRInvalidSoftwareStatementSignature.java` | start, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRNoMTLS.java` | FAPI1AdvancedFinalBrazilDCRNoMTLS, mapToWrongMTLS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRNoRedirectUri.java` | callRegistrationEndpoint, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRNoSoftwareStatement.java` | callRegistrationEndpoint, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRPaymentConsentRequestAudAsArray.java` | onConfigure, baseUrl, config |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfig.java` | originalRedirectUri, updateClientConfigWithInvalidSsa, callRegistrationEndpoint, updateClientConfigWithBadAccessToken, onPostAuthorizationFlowComplete, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfigBadJwksUri.java` | start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfigInvalidJwksByValue.java` | start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRUpdateClientConfigInvalidRedirectUri.java` | start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilEnsureEncryptionRequired.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalClientTest.java` | FAPI1AdvancedFinalClientTest, addCustomValuesToIdToken, createAuthorizationEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalClientTestNoScopeInTokenEndpointResponse.java` | issueAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationCodeIsBoundToClient.java` | performIdTokenValidation, FAPI1AdvancedFinalEnsureAuthorizationCodeIsBoundToClient, performPostAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutRequestObjectFails.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutStateSuccess.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionInTokenEndpoint.java` | processTokenEndpointResponse, FAPI1AdvancedFinalEnsureClientAssertionInTokenEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithExpIs5MinutesInPastFails.java` | FAPI1AdvancedFinalEnsureClientAssertionWithExpIs5MinutesInPastFails, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithIssAudSucceeds.java` | FAPI1AdvancedFinalEnsureClientAssertionWithIssAudSucceeds, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithNoSubFails.java` | FAPI1AdvancedFinalEnsureClientAssertionWithNoSubFails, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientAssertionWithWrongAudFails.java` | processTokenEndpointResponse, FAPI1AdvancedFinalEnsureClientAssertionWithWrongAudFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureClientIdInTokenEndpoint.java` | processTokenEndpointResponse, FAPI1AdvancedFinalEnsureClientIdInTokenEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureDifferentNonceInsideAndOutsideRequestObject.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureExpiredRequestObjectFails.java` | config, onAuthorizationCallbackResponse, baseUrl, onConfigure, processParResponse, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureMTLSHolderOfKeyRequired.java` | FAPI1AdvancedFinalEnsureMTLSHolderOfKeyRequired, performPostAuthorizationFlow, handleSuccessfulAuthorizationEndpointResponse, start, validateTokenEndpointResponseSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureMatchingKeyInAuthorizationRequest.java` | processParResponse, createAuthorizationRequestObject, FAPI1AdvancedFinalEnsureMatchingKeyInAuthorizationRequest, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRedirectUriInAuthorizationRequest.java` | FAPI1AdvancedFinalEnsureRedirectUriInAuthorizationRequest, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRegisteredRedirectUri.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectSignatureAlgorithmIsNotNone.java` | baseUrl, processParResponse, onAuthorizationCallbackResponse, onConfigure, config |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithBadAudFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithExpOver60Fails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithInvalidSignatureFails.java` | config, onConfigure, baseUrl, processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithLongNonce.java` | processParResponse, FAPI1AdvancedFinalEnsureRequestObjectWithLongNonce, onAuthorizationCallbackResponse, createPlaceholder |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithLongState.java` | onAuthorizationCallbackResponse, processParResponse, createPlaceholder, FAPI1AdvancedFinalEnsureRequestObjectWithLongState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithNbfOver60Fails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutExpFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNbfFails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNonceFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutRedirectUriFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutScopeFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseModeQuery.java` | processCallback, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseTypeCodeFails.java` | processParResponse, processCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureServerHandlesNonMatchingIntentId.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureSignedClientAssertionWithRS256Fails.java` | FAPI1AdvancedFinalEnsureSignedClientAssertionWithRS256Fails, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureSignedRequestObjectWithRS256Fails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARAttemptReuseRequestUri.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARAttemptToUseExpiredRequestUri.java` | verifyError, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePKCECodeVerifierRequired.java` | processTokenEndpointResponse, addPkceCodeVerifier, FAPI1AdvancedFinalPAREnsurePKCECodeVerifierRequired |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePKCERequired.java` | FAPI1AdvancedFinalPAREnsurePKCERequired, onAuthorizationCallbackResponse, makeCreateAuthorizationRequestSteps, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePlainPKCERejected.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsureRequestUriIsBoundToClient.java` | verifyError, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARIncorrectPKCECodeVerifierRejected.java` | processTokenEndpointResponse, FAPI1AdvancedFinalPARIncorrectPKCECodeVerifierRejected |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidAudienceInRequestObject.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidHttpVerb.java` | performParAuthorizationRequestFlow, FAPI1AdvancedFinalPARRejectInvalidHttpVerb |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidRedirectUri.java` | performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectRequestUriInParAuthorizationRequest.java` | performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalRefreshToken.java` | requestAuthorizationCode, sendRefreshTokenRequestAndCheckIdTokenClaims, performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalTestEssentialAcrScaClaim.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalUserRejectsAuthentication.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2BrazilDCR.java` | deleteClient, validateSsa, getClientDetails, AbstractFAPI2SPID2BrazilDCR, onPostAuthorizationFlowComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2BrazilDCRMTLSIssue.java` | mapToWrongMTLS, setupResourceEndpoint, start, callRegistrationEndpoint, AbstractFAPI2SPID2BrazilDCRMTLSIssue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ClientTest.java` | validateRedirectUriInRequestObject, validateRequestObjectCommonChecks, requestId, validateResourceEndpointHeaders, brazilHandleNewPaymentInitiationRequest, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2DiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2EnsureRequestObjectWithoutState.java` | onAuthorizationCallbackResponse, handleSuccessfulAuthorizationEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2PerformTokenEndpoint.java` | AbstractFAPI2SPID2PerformTokenEndpoint, performPostAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ServerTestModule.java` | performPostAuthorizationFlow, processCallbackForJARM, handleSuccessfulAuthorizationEndpointResponse, processCallback, isMTLS, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2AttemptReuseAuthorizationCodeAfterOneSecond.java` | verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2AustraliaConnectIdTestClaimsParameterIdTokenIdentityClaims.java` | exchangeAuthorizationCode |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilClientDCRHappyPathTest.java` | validateClientRegistrationBrazilSpecificChecks, validateClientRegistrationMetadata, validateRedirectUriInRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRBadMTLS.java` | FAPI2SPID2BrazilDCRBadMTLS, mapToWrongMTLS, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRClientDeletion.java` | FAPI2SPID2BrazilDCRClientDeletion, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRHappyFlow.java` | baseUrl, onConfigure, config, FAPI2SPID2BrazilDCRHappyFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRHappyFlowVariant.java` | FAPI2SPID2BrazilDCRHappyFlowVariant, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRHappyFlowVariant2.java` | FAPI2SPID2BrazilDCRHappyFlowVariant2, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidJwksByValue.java` | FAPI2SPID2BrazilDCRInvalidJwksByValue, setupResourceEndpoint, start, addJwksToRequest, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidJwksUri.java` | FAPI2SPID2BrazilDCRInvalidJwksUri, setupResourceEndpoint, setupJwksUri, callRegistrationEndpoint, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidRedirectUri.java` | callRegistrationEndpoint, FAPI2SPID2BrazilDCRInvalidRedirectUri, start, validateSsa, setupResourceEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidRegistrationAccessToken.java` | start, FAPI2SPID2BrazilDCRInvalidRegistrationAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRInvalidSoftwareStatementSignature.java` | FAPI2SPID2BrazilDCRInvalidSoftwareStatementSignature, callRegistrationEndpoint, start, setupResourceEndpoint, getSsa |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRNoMTLS.java` | mapToWrongMTLS, FAPI2SPID2BrazilDCRNoMTLS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRNoRedirectUri.java` | FAPI2SPID2BrazilDCRNoRedirectUri, start, setupResourceEndpoint, callRegistrationEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRNoSoftwareStatement.java` | addSoftwareStatementToRegistrationRequest, setupResourceEndpoint, callRegistrationEndpoint, start, FAPI2SPID2BrazilDCRNoSoftwareStatement |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRTestPlan.java` | testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfig.java` | updateClientConfigWithInvalidSsa, updateClientConfigWithNoSsa, originalRedirectUri, FAPI2SPID2BrazilDCRUpdateClientConfig, updateClientConfigWithTlsIssue, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfigBadJwksUri.java` | originalRedirectUri, start, FAPI2SPID2BrazilDCRUpdateClientConfigBadJwksUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfigInvalidJwksByValue.java` | start, originalRedirectUri, FAPI2SPID2BrazilDCRUpdateClientConfigInvalidJwksByValue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRUpdateClientConfigInvalidRedirectUri.java` | start, originalRedirectUri, FAPI2SPID2BrazilDCRUpdateClientConfigInvalidRedirectUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureAuthorizationResponseWithInvalidMissingStateFails.java` | addCustomValuesToAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureAuthorizationResponseWithInvalidStateFails.java` | addCustomValuesToAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithExpiredExpFails.java` | addCustomValuesToJarmResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithInvalidAudFails.java` | addCustomValuesToJarmResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithInvalidIssFails.java` | addCustomValuesToJarmResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithoutAudFails.java` | addCustomValuesToJarmResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithoutExpFails.java` | addCustomValuesToJarmResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestEnsureJarmWithoutIssFails.java` | addCustomValuesToJarmResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestHappyPath.java` | onConfigurationCompleted, addCustomValuesToIdToken, createAuthorizationEndpointResponse, FAPI2SPID2ClientTestHappyPath |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestInvalidAuthorizationResponseIss.java` | addCustomValuesToAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestRemoveAuthorizationResponseIss.java` | addCustomValuesToAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestTokenEndpointResponseWithoutExpiresIn.java` | FAPI2SPID2ClientTestTokenEndpointResponseWithoutExpiresIn, addCustomValuesToIdToken, issueAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestTokenTypeCaseInsenstivity.java` | FAPI2SPID2ClientTestTokenTypeCaseInsenstivity, addCustomValuesToIdToken, issueAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2DiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationCodeIsBoundToClient.java` | performPostAuthorizationFlow, FAPI2SPID2EnsureAuthorizationCodeIsBoundToClient |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationRequestWithoutStateSuccess.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionInTokenEndpoint.java` | processTokenEndpointResponse, FAPI2SPID2EnsureClientAssertionInTokenEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithExpIs5MinutesInPastFails.java` | FAPI2SPID2EnsureClientAssertionWithExpIs5MinutesInPastFails, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithIssAudSucceeds.java` | FAPI2SPID2EnsureClientAssertionWithIssAudSucceeds, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithNoSubFails.java` | FAPI2SPID2EnsureClientAssertionWithNoSubFails, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientAssertionWithWrongAudFails.java` | FAPI2SPID2EnsureClientAssertionWithWrongAudFails, processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureClientIdInTokenEndpoint.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentNonceInsideAndOutsideRequestObject.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentStateInsideAndOutsideRequestObject.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureExpiredRequestObjectFails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureHolderOfKeyRequired.java` | performPostAuthorizationFlow, validateTokenEndpointResponseSteps, start, FAPI2SPID2EnsureHolderOfKeyRequired, handleSuccessfulAuthorizationEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureMatchingKeyInAuthorizationRequest.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureMismatchedDpopJktFails.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRedirectUriInAuthorizationRequest.java` | FAPI2SPID2EnsureRedirectUriInAuthorizationRequest, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRegisteredRedirectUri.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithBadAudFails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithExpOver60Fails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithInvalidSignatureFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithLongNonce.java` | createPlaceholder, FAPI2SPID2EnsureRequestObjectWithLongNonce, processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithLongState.java` | FAPI2SPID2EnsureRequestObjectWithLongState, processParResponse, createPlaceholder, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbf8SecondsInTheFutureIsAccepted.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbfOver60Fails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutExpFails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutNbfFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutRedirectUriFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureResponseTypeCodeIdTokenFails.java` | processCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureServerHandlesNonMatchingIntentId.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureSignedClientAssertionWithRS256Fails.java` | processTokenEndpointResponse, FAPI2SPID2EnsureSignedClientAssertionWithRS256Fails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureSignedRequestObjectWithRS256Fails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopJkt.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopProofJkt.java` | processTokenEndpointResponse, onConfigure, baseUrl, FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopProofJkt, config |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureUnsignedAuthorizationRequestWithoutUsingParFails.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureUnsignedRequestAtParEndpointFails.java` | onAuthorizationCallbackResponse, FAPI2SPID2EnsureUnsignedRequestAtParEndpointFails, baseUrl, onConfigure, processParResponse, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2HappyFlow.java` | onConfigure, checkResourceEndpointTLS, baseUrl, checkEndpointTLS, config, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARAttemptReuseRequestUri.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARAttemptToUseExpiredRequestUri.java` | onAuthorizationCallbackResponse, verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREndpointAsArrayAudienceFails.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREndpointAsAudienceFails.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsureJWTClientAssertionWithIatNbf8SecondsInTheFutureIsAccepted.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsureJWTClientAssertionWithIatNbfOver60SecondsInTheFutureFails.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePKCECodeVerifierRequired.java` | processTokenEndpointResponse, addPkceCodeVerifier, FAPI2SPID2PAREnsurePKCECodeVerifierRequired |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePKCERequired.java` | makeCreateAuthorizationRequestSteps, FAPI2SPID2PAREnsurePKCERequired, processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePlainPKCERejected.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsureRequestUriIsBoundToClient.java` | verifyError, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARIncorrectPKCECodeVerifierRejected.java` | processTokenEndpointResponse, FAPI2SPID2PARIncorrectPKCECodeVerifierRejected |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARRejectInvalidHttpVerb.java` | FAPI2SPID2PARRejectInvalidHttpVerb, performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARRejectRequestUriInParAuthorizationRequest.java` | performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARTokenEndpointAsAudienceFails.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2RefreshToken.java` | exchangeAuthorizationCode, sendRefreshTokenRequestAndCheckIdTokenClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestClaimsParameterIdentityClaims.java` | requestProtectedResource |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestEssentialAcrScaClaim.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2UserRejectsAuthentication.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1.java` | performValidateAuthorizationResponse, handleSuccessfulTokenEndpointResponse, performPostAuthorizationFlow, validateErrorFromBackchannelAuthorizationRequestResponse, finishTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1EnsureSendingInvalidBackchannelAuthorizationRequest.java` | processNotificationCallback, requestParts |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1MultipleClient.java` | currentClientString, unmapClient, AbstractFAPICIBAID1MultipleClient, switchToSecondClient |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBABrazilDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1.java` | performPostAuthorizationFlow, performProfileAuthorizationEndpointSetup, finishTest, checkEndpointTLS, checkAccountRequestEndpointTLS, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1DiscoveryEndpointVerification.java` | performEndpointVerification, performProfileSpecificChecks, variantModeChecks, FAPICIBAID1DiscoveryEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureClientAssertionSignatureAlgorithmInBackchannelAuthorizationRequestIsRS256Fails.java` | validateErrorFromBackchannelAuthorizationRequestResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureClientAssertionSignatureAlgorithmInTokenEndpointRequestIsRS256Fails.java` | requestParts, processNotificationCallback, performPostAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureClientAssertionWithIssAudToTokenEndpointSucceeds.java` | requestParts, processNotificationCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureDifferentClientIdAndIssuerInBackchannelAuthorizationRequest.java` | validateErrorFromBackchannelAuthorizationRequestResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureMTLSHolderOfKeyRequired.java` | requestParts, start, processNotificationCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureRequestObjectSignatureAlgorithmIsRS256Fails.java` | performAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWithoutClientAssertionInBackchannelAuthorizationRequestFails.java` | validateErrorFromBackchannelAuthorizationRequestResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWithoutClientAssertionInTokenEndpointFails.java` | processNotificationCallback, requestParts |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWrongAuthenticationRequestIdInTokenEndpointRequest.java` | performPostAuthorizationResponse, processNotificationCallback, requestParts |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWrongClientIdInBackchannelAuthorizationRequest.java` | validateErrorFromBackchannelAuthorizationRequestResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1EnsureWrongClientIdInTokenEndpointRequest.java` | requestParts, processNotificationCallback, performPostAuthorizationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1MultipleCallToTokenEndpoint.java` | requestParts, processNotificationCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1PingNotificationEndpointReturnsABody.java` | processNotificationCallback, handlePingCallback, requestParts, requestParts, FAPICIBAID1PingNotificationEndpointReturnsABody |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1RefreshToken.java` | sendRefreshTokenRequestAndCheckIdTokenClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/AbstractFAPICIBAClientTest.java` | path, requestId, useClientCredentialsAccessToken, checkMtlsCertificate, requestId, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelExpiredIdTokenHintTest.java` | backchannelEndpointCallComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelInvalidIdTokenHintTest.java` | backchannelEndpointCallComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelResponseMissingAuthReqIdTest.java` | backchannelEndpointCallComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientBackchannelUnknownUserIdTest.java` | backchannelEndpointCallComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientNoScopeInTokenEndpointResponseTest.java` | issueAccessToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientPingWithInvalidBearerTokenTest.java` | sendPingRequestAndVerifyResponse, FAPICIBAClientPingWithInvalidBearerTokenTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientTokenAccessDeniedTest.java` | tokenEndpointCallComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientTokenExpiredTokenTest.java` | tokenEndpointCallComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2AttemptReuseAuthorizationCode.java` | verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2EnsureRequestObjectWithoutState.java` | handleSuccessfulAuthorizationEndpointResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2PerformTokenEndpoint.java` | performPostAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2ServerTestModule.java` | performIdTokenValidation, createAuthorizationCodeRequest, handleSuccessfulAuthorizationEndpointResponse, processTokenEndpointResponse, processCallbackForJARM, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2.java` | checkEndpointTLS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2AttemptReuseAuthorizationCodeAfterOneSecond.java` | verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2ClientTestIatIsWeekInPast.java` | requestId, FAPIRWID2ClientTestIatIsWeekInPast, authorizationCodeGrantType |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2DiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationCodeIsBoundToClient.java` | FAPIRWID2EnsureAuthorizationCodeIsBoundToClient, performPostAuthorizationFlow, performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutRequestObjectFails.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutStateSuccess.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionInTokenEndpoint.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithExpIs5MinutesInPastFails.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithIssAudSucceeds.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithNoSubFails.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientAssertionWithWrongAudFails.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureClientIdInTokenEndpoint.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureDifferentNonceInsideAndOutsideRequestObject.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureExpiredRequestObjectFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureMTLSHolderOfKeyRequired.java` | performPostAuthorizationFlow, handleSuccessfulAuthorizationEndpointResponse, start, FAPIRWID2EnsureMTLSHolderOfKeyRequired, validateTokenEndpointResponseSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureMatchingKeyInAuthorizationRequest.java` | FAPIRWID2EnsureMatchingKeyInAuthorizationRequest, processParResponse, createAuthorizationRequestObject, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRedirectUriInAuthorizationRequest.java` | FAPIRWID2EnsureRedirectUriInAuthorizationRequest, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRegisteredRedirectUri.java` | processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithBadAudFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithInvalidSignatureFails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithLongNonce.java` | createPlaceholder, FAPIRWID2EnsureRequestObjectWithLongNonce, processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithLongState.java` | onAuthorizationCallbackResponse, FAPIRWID2EnsureRequestObjectWithLongState, createPlaceholder, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutExpFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutNonceFails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutRedirectUriFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutScopeFails.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseModeQuery.java` | processParResponse, processCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseTypeCodeFails.java` | processParResponse, processCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureServerHandlesNonMatchingIntentId.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureSignedClientAssertionWithRS256Fails.java` | processTokenEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureSignedRequestObjectWithRS256Fails.java` | processParResponse, onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARAttemptReuseRequestUri.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARAttemptToUseExpiredRequestUri.java` | onAuthorizationCallbackResponse, verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PAREnsureRequestUriIsBoundToClient.java` | onAuthorizationCallbackResponse, verifyError |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidAudienceInRequestObject.java` | onAuthorizationCallbackResponse, processParResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidHttpVerb.java` | FAPIRWID2PARRejectInvalidHttpVerb, performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidRedirectUri.java` | performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectRequestUriInParAuthorizationRequest.java` | performParAuthorizationRequestFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2RefreshToken.java` | requestAuthorizationCode, FAPIRWID2RefreshToken, addPromptConsentToAuthorizationEndpointRequest, performIdTokenValidation, createAuthorizationRequest, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2TestEssentialAcrScaClaim.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2UserRejectsAuthentication.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCAuthCodeReuse.java` | checkResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCDynamicRegistrationTest.java` | processCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTest.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestUriServerTest.java` | config, onConfigure, baseUrl |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCReturnedClaimsServerTest.java` | validateIdTokenForResponseTypeIdToken, skipTestIfScopesNotSupported, validateUserInfoResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRpInitiatedLogout.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCSameAuthTwiceServerTest.java` | validateFirstIdToken, onPostAuthorizationFlowComplete, validateFirstAndSecondIdTokens |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java` | additionalTokenEndpointResponseValidation, onAuthorizationCallbackResponse, performAuthorizationEndpointIdTokenValidation, performGenericAuthorizationEndpointErrorResponseValidation, performAuthorizationFlow, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCUserInfoTest.java` | validateExtractedUserInfoResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLogin.java` | performAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLoginNonHttps.java` | performAuthorizationFlow, configureDynamicClient |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuse.java` | checkResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBackChannelRpInitiatedLogout.java` | validateLogoutResults |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBackchannelLogoutDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java` | validateIdTokenForResponseTypeIdToken, validateUserInfoResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureClientAssertionWithIssAudSucceeds.java` | requestAuthorizationCode |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRedirectUriInAuthorizationRequest.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java` | performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceFails.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFrontChannelRpInitiatedLogout.java` | validateLogoutResults |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFrontchannelLogoutDiscoveryEndpointVerification.java` | OIDCCFrontchannelLogoutDiscoveryEndpointVerification, performEndpointVerification, baseMtlsUrl, configure, externalUrlOverride, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenRS256.java` | performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenSignature.java` | performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenUnsigned.java` | performIdTokenValidation, skipTestIfSigningAlgorithmNotSupported |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge1.java` | performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge10000.java` | validateFirstIdToken, validateFirstAndSecondIdTokens |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriRegFrag.java` | configureDynamicClient |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java` | sendRefreshTokenRequestAndCheckIdTokenClaims, performPostAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshTokenRPKeyRotation.java` | sendRefreshTokenRequestAndCheckIdTokenClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRegistrationSectorBad.java` | configureDynamicClient |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRegistrationSectorUri.java` | performAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriSignedRS256.java` | baseUrl, onConfigure, config |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java` | onAuthorizationCallbackResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCResponseTypeMissing.java` | processCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogout.java` | validateLogoutResults, requestParts |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogoutDiscoveryEndpointVerification.java` | performEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogoutNoState.java` | requestParts, validateLogoutResults |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeEmail.java` | validateUserInfoResponse, performIdTokenValidation |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerRotateKeys.java` | fetchAndValidateJwks, autoStart, OIDCCServerRotateKeys, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerTest.java` | performAuthorizationEndpointIdTokenValidation, performAuthorizationCodeValidation, additionalTokenEndpointResponseValidation, performIdTokenValidation, onPostAuthorizationFlowComplete |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCSessionManagementDiscoveryEndpointVerification.java` | performEndpointVerification, OIDCCSessionManagementDiscoveryEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCSessionManagementRpInitiatedLogout.java` | validateLogoutResults, requestParts |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostBody.java` | onPostAuthorizationFlowComplete, callUserInfoEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoRS256.java` | config, baseUrl, extractUserInfoResponse, onConfigure |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTest.java` | encryptUserInfoResponseIfNecessary, addAuthTimeToIdToken, allowUnsignedRequestObjects, finishTestIfAllRequestsAreReceived, validateRegistrationRequest, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTest.java` | extractNonceFromAuthorizationEndpointRequestParameters |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestDistributedClaims.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestFormPostError.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryJwksUriKeys.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryOpenIDConfiguration.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryWebfingerURL.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDynamicRegistration.java` | finishTestIfAllRequestsAreReceived, OIDCCClientTestDynamicRegistration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotation.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientBackChannelLogoutTest.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientFrontChannelLogoutTest.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientLogoutTest.java` | validateEndSessionEndpointParameters, finishTestIfAllRequestsAreReceived, encryptLogoutTokenIfNecessary |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogout.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutAlgNone.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutNoEvent.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWithNonce.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongAlg.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongAud.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongEvent.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongIssuer.java` | validateBackChannelLogoutResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestFrontChannelLogoutRPInitiated.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogout.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestSessionManagement.java` | finishTestIfAllRequestsAreReceived |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/AbstractOpenIDFederationTest.java` | validateFetchResponse, validateAbsenceOfMetadataPolicy, validateOpenIDRelyingPartyMetadata, fromEntity, CyclicPathException, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/AppendSubToFederationEndpointUrl.java` | AppendSubToFederationEndpointUrl |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/CallEntityStatementEndpointAndReturnFullResponse.java` | CallEntityStatementEndpointAndReturnFullResponse, getAcceptHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/CallFetchEndpointAndReturnFullResponse.java` | CallFetchEndpointAndReturnFullResponse, getAcceptHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/CallListEndpointAndReturnFullResponse.java` | CallListEndpointAndReturnFullResponse, getAcceptHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/EntityUtils.java` | stripWellKnown, appendWellKnown, entityIdentifier, url |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ExtractFederationEntityMetadataUrls.java` | ExtractFederationEntityMetadataUrls |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ExtractJWTFromFederationEndpointResponse.java` | ExtractJWTFromFederationEndpointResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ExtractRegisteredClaimsFromFederationResponse.java` | ExtractRegisteredClaimsFromFederationResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationCompareTrustChainToResolveTest.java` | resolveEndpoint, getTrustChainFromResolveEndpoint, start, buildTrustChain, OpenIDFederationCompareTrustChainToResolveTest, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationEnsureFetchWithInvalidSubFailsTest.java` | OpenIDFederationEnsureFetchWithInvalidSubFailsTest, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationEnsureFetchWithIssAsSubFailsTest.java` | OpenIDFederationEnsureFetchWithIssAsSubFailsTest, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationEntityConfigurationTest.java` | OpenIDFederationEntityConfigurationTest, start |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationListAndFetchTest.java` | entities, OpenIDFederationListAndFetchTest, listEndpoint, validateListEndpoint, validateFetchEndpoint, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateAbsenceOfAuthorityHints.java` | ValidateAbsenceOfAuthorityHints |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateDiscoveryMetadataSequence.java` | clientRegistration, ValidateDiscoveryMetadataSequence, ValidateDiscoveryMetadataSequence.<init>, clientRegistration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateEntityStatementMetadata.java` | ValidateEntityStatementMetadata |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationResponseBasicClaimsSequence.java` | ValidateFederationResponseBasicClaimsSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationResponseSignatureSequence.java` | ValidateFederationResponseSignatureSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationUrl.java` | ValidateFederationUrl |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/ConditionSequence.java` | builder, conditionToInsertAt, insertAfter |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/PerformStandardIdTokenChecks.java` | PerformStandardIdTokenChecks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java` | callAndContinueOnFailure, required, objId, fireTestFinished, strings, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2verifier/AbstractVPID2VerifierTest.java` | validateClientMetadata, validateRequestObject, validateAuthorizationEndpointRequestParameters, endTestIfRequiredAuthorizationRequestParametersAreMissing |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2verifier/VPID2VerifierHappyFlow.java` | VPID2VerifierHappyFlow, extractNonceFromAuthorizationEndpointRequestParameters |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/AbstractVPID2WalletTest.java` | processReceivedResponse, completeClientConfiguration, processCallback, currentClientString, handleDirectPost, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/as/FAPIBrazilSignPaymentConsentResponse_UnitTest.java` | testEvaluate_audAsArray, testEvaluate_audAsString |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/CreateCreateAccountRequestRequest_UnitTest.java` | env, testEvaluateExtra, CreateCreateAccountRequestRequest_UnitTest, testEvaluate, cond, ... |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/condition/client/FAPIBrazilSignPaymentConsentRequest_UnitTest.java` | testEvaluate_audAsString, testEvaluate_audAsArray |

## Connected Communities

- **openid/conformance · callAndStopOnFailure · Condition** (737 cross-edges)
- **conformance-suite/src · Environment** (89 cross-edges)
- **openid/conformance · evaluate · AddPromptNoneToAuthorizationEndpointRequest** (48 cross-edges)
- **openid/conformance · condition** (34 cross-edges)
- **openid/conformance · fireTestSkipped** (14 cross-edges)
- **conformance-suite/src · execute** (6 cross-edges)
- **openid/conformance · callAndContinueOnFailure** (6 cross-edges)
- **conformance-suite/src · Variant.<init>** (4 cross-edges)
- **conformance-suite/src · TestModuleHolder.<init>** (3 cross-edges)
- **conformance/openid · onPostAuthorizationFlowComplete** (2 cross-edges)
- **conformance/fapi1advancedfinal · CreateAuthorizationRequestSteps** (1 cross-edges)
- **openid/conformance · callAndStopOnFailure · AddOBIntentIdToIdTokenClaims** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-322")
explore(operation:"context", task:"understand conformance-suite/src · callAndContinueOnFailure", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
