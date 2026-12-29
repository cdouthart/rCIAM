---
name: gortex-openid-conformance-condition
description: "Work in the openid/conformance · condition area — 389 symbols across 155 files (69% cohesion)"
---

# openid/conformance · condition

389 symbols | 155 files | 69% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddArrayContainingIssuerAndAnotherValueAsAudToClientAuthenticationAssertionClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddAudToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddBadAudToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddBadRedirectUriToRequestParameters.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddBadRequestUriToAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddCodeChallengeToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddDpopHeaderForResourceEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddExpToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddExpValueIs70MinutesInFutureToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddExpiredExpToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddIncorrectNonceToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddInvalidDpopJktToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddMultipleAudToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddNbfValueIs70MinutesInPastToRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddPAREndpointAsAudToClientAuthenticationAssertionClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddResponseUriToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddStateToAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfOidcStandardClaimsSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateDpopClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateRandomCodeVerifier.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/Fapi2DPoPNegativeConditions.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/InvalidateRequestObjectSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveAuthorizationEndpointRequestResponseMode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveRedirectUriFromRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveScopeFromRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ReverseScopeOrderInAuthorizationEndpointRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseModeToQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseTypeToCode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopAccessTokenHash.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopExpToFiveMinutesInFuture.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopHtmHtuForResourceEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopIatTo10SecondsInPast.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopIatTo8SecondsInFuture.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopNbfToNow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SignDpopProof.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SignRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/UpdateClientAuthenticationAssertionClaimsWithISSAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalEnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalExpectingAuthorizationEndpointPlaceholderOrCallback.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilEnsureEncryptionRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutStateSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureDifferentNonceInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureExpiredRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureOtherScopeOrderSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectSignatureAlgorithmIsNotNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithBadAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithExpOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithInvalidSignatureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithNbfOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNbfFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNonceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutRedirectUriFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutScopeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseModeQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseTypeCodeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureServerAcceptsRequestObjectWithMultipleAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureValidPKCESucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARArrayAsAudienceForJWTClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARCheckAudienceForJWTClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePlainPKCERejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARIncorrectPKCECodeVerifierRejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidAudienceInRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectRequestUriInParAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2EnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ExpectingAuthorizationEndpointPlaceholderOrCallback.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ServerTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2AustraliaConnectIdTestClaimsParameterIdTokenIdentityClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2CheckDpopProofNbfExp.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2DpopNegativeTests.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationRequestWithoutStateSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentNonceInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentStateInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDpopAuthCodeBindingSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDpopProofWithIat10SecondsAfterSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDpopProofWithIat10SecondsBeforeSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureExpiredRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureMismatchedDpopJktFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureOtherScopeOrderSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithBadAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithExpOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithInvalidSignatureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbf8SecondsInTheFutureIsAccepted.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbfOver60Fails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutNbfFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutRedirectUriFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureResponseTypeCodeIdTokenFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureServerAcceptsRequestObjectWithMultipleAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopJkt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureUnsignedAuthorizationRequestWithoutUsingParFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARArrayAsAudienceForJWTClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREndpointAsAudienceForJWTClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePlainPKCERejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARIncorrectPKCECodeVerifierRejected.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARRejectRequestUriInParAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARTokenEndpointAsAudienceForJWTClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2StateOnlyOutsideRequestObjectNotUsed.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestClaimsParameterIdentityClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2EnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2ExpectingAuthorizationEndpointPlaceholderOrCallback.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutStateSuccess.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureDifferentNonceInsideAndOutsideRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureExpiredRequestObjectFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureOtherScopeOrderSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithBadAudFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithInvalidSignatureFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutExpFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutNonceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutRedirectUriFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutScopeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseModeQuery.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseTypeCodeFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureServerAcceptsRequestObjectWithMultipleAud.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureValidPKCESucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARCheckAudienceForJWTClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidAudienceInRequestObject.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectRequestUriInParAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsLocales.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPage.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPopup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRedirectUriInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestObjectWithRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithUnknownParameterSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCLoginHint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryAdded.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryMismatch.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshTokenRPKeyRotation.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUiLocales.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCEnsureOtherScopeOrderSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/AbstractConditionSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/ConditionSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/SkippedCondition.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateDpopProofSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestSteps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/ConditionCallBuilder.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/ConditionSequenceCallBuilder.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/TestExecutionUnit.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ResponseType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/AbstractVPID2WalletTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletHappyFlowNoState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletHappyFlowWithStateAndRedirect.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletInvalidRequestObjectSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletResponseUriNotClientId.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddArrayContainingIssuerAndAnotherValueAsAudToClientAuthenticationAssertionClaims.java` | AddArrayContainingIssuerAndAnotherValueAsAudToClientAuthenticationAssertionClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddAudToRequestObject.java` | AddAudToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddBadAudToRequestObject.java` | AddBadAudToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddBadRedirectUriToRequestParameters.java` | AddBadRedirectUriToRequestParameters |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddBadRequestUriToAuthorizationRequest.java` | BAD_REQUEST_URI_VALUE, AddBadRequestUriToAuthorizationRequest, REQUEST_URI_KEY |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddCodeChallengeToAuthorizationEndpointRequest.java` | AddCodeChallengeToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddDpopHeaderForResourceEndpointRequest.java` | AddDpopHeaderForResourceEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddExpToRequestObject.java` | AddExpToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddExpValueIs70MinutesInFutureToRequestObject.java` | AddExpValueIs70MinutesInFutureToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddExpiredExpToRequestObject.java` | AddExpiredExpToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddIncorrectNonceToAuthorizationEndpointRequest.java` | AddIncorrectNonceToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddInvalidDpopJktToAuthorizationEndpointRequest.java` | AddInvalidDpopJktToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddMultipleAudToRequestObject.java` | AddMultipleAudToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddNbfValueIs70MinutesInPastToRequestObject.java` | AddNbfValueIs70MinutesInPastToRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddPAREndpointAsAudToClientAuthenticationAssertionClaims.java` | AddPAREndpointAsAudToClientAuthenticationAssertionClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddResponseUriToAuthorizationEndpointRequest.java` | AddResponseUriToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AddStateToAuthorizationEndpointRequest.java` | AddStateToAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckIfOidcStandardClaimsSupported.java` | CheckIfOidcStandardClaimsSupported, environmentVariable, envVarAtLeastOneOidcStandardClaimSupport |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateDpopClaims.java` | CreateDpopClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CreateRandomCodeVerifier.java` | CreateRandomCodeVerifier |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/Fapi2DPoPNegativeConditions.java` | claims, env, RemoveDpopFromResourceRequest, FixedJtiClaim, changeClaim |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/InvalidateRequestObjectSignature.java` | InvalidateRequestObjectSignature |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveAuthorizationEndpointRequestResponseMode.java` | RemoveAuthorizationEndpointRequestResponseMode |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveRedirectUriFromRequestObject.java` | RemoveRedirectUriFromRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/RemoveScopeFromRequestObject.java` | RemoveScopeFromRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/ReverseScopeOrderInAuthorizationEndpointRequest.java` | envKey, ReverseScopeOrderInAuthorizationEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseModeToQuery.java` | SetAuthorizationEndpointRequestResponseModeToQuery |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetAuthorizationEndpointRequestResponseTypeToCode.java` | SetAuthorizationEndpointRequestResponseTypeToCode |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopAccessTokenHash.java` | SetDpopAccessTokenHash |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopExpToFiveMinutesInFuture.java` | SetDpopExpToFiveMinutesInFuture |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopHtmHtuForResourceEndpoint.java` | SetDpopHtmHtuForResourceEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopIatTo10SecondsInPast.java` | SetDpopIatTo10SecondsInPast |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopIatTo8SecondsInFuture.java` | SetDpopIatTo8SecondsInFuture |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SetDpopNbfToNow.java` | SetDpopNbfToNow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SignDpopProof.java` | SignDpopProof |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/SignRequestObject.java` | SignRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/UpdateClientAuthenticationAssertionClaimsWithISSAud.java` | UpdateClientAuthenticationAssertionClaimsWithISSAud |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalEnsureRequestObjectWithoutState.java` | makeCreateAuthorizationRequestSteps, AbstractFAPI1AdvancedFinalEnsureRequestObjectWithoutState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalExpectingAuthorizationEndpointPlaceholderOrCallback.java` | performNormalRedirect, performRedirect, AbstractFAPI1AdvancedFinalExpectingAuthorizationEndpointPlaceholderOrCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilEnsureEncryptionRequired.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalBrazilEnsureEncryptionRequired |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutStateSuccess.java` | FAPI1AdvancedFinalEnsureAuthorizationRequestWithoutStateSuccess, performRedirect |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureDifferentNonceInsideAndOutsideRequestObject.java` | FAPI1AdvancedFinalEnsureDifferentNonceInsideAndOutsideRequestObject, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureExpiredRequestObjectFails.java` | makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureOtherScopeOrderSucceeds.java` | makeCreateAuthorizationRequestSteps, FAPI1AdvancedFinalEnsureOtherScopeOrderSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectSignatureAlgorithmIsNotNone.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalEnsureRequestObjectSignatureAlgorithmIsNotNone |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithBadAudFails.java` | FAPI1AdvancedFinalEnsureRequestObjectWithBadAudFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithExpOver60Fails.java` | FAPI1AdvancedFinalEnsureRequestObjectWithExpOver60Fails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithInvalidSignatureFails.java` | FAPI1AdvancedFinalEnsureRequestObjectWithInvalidSignatureFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithNbfOver60Fails.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalEnsureRequestObjectWithNbfOver60Fails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutExpFails.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalEnsureRequestObjectWithoutExpFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNbfFails.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalEnsureRequestObjectWithoutNbfFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutNonceFails.java` | FAPI1AdvancedFinalEnsureRequestObjectWithoutNonceFails, makeCreateAuthorizationRequestObjectSteps, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutRedirectUriFails.java` | FAPI1AdvancedFinalEnsureRequestObjectWithoutRedirectUriFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutScopeFails.java` | FAPI1AdvancedFinalEnsureRequestObjectWithoutScopeFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureRequestObjectWithoutState.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalEnsureRequestObjectWithoutState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseModeQuery.java` | FAPI1AdvancedFinalEnsureResponseModeQuery, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureResponseTypeCodeFails.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalEnsureResponseTypeCodeFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureServerAcceptsRequestObjectWithMultipleAud.java` | makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureValidPKCESucceeds.java` | makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARArrayAsAudienceForJWTClientAssertion.java` | addClientAuthenticationToTokenEndpointRequest, addClientAuthenticationToPAREndpointRequest, FAPI1AdvancedFinalPARArrayAsAudienceForJWTClientAssertion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARCheckAudienceForJWTClientAssertion.java` | FAPI1AdvancedFinalPARCheckAudienceForJWTClientAssertion, addClientAuthenticationToPAREndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPAREnsurePlainPKCERejected.java` | makeCreateAuthorizationRequestSteps, FAPI1AdvancedFinalPAREnsurePlainPKCERejected |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARIncorrectPKCECodeVerifierRejected.java` | addPkceCodeVerifier |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidAudienceInRequestObject.java` | makeCreateAuthorizationRequestObjectSteps, FAPI1AdvancedFinalPARRejectInvalidAudienceInRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectInvalidRedirectUri.java` | FAPI1AdvancedFinalPARRejectInvalidRedirectUri, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalPARRejectRequestUriInParAuthorizationRequest.java` | FAPI1AdvancedFinalPARRejectRequestUriInParAuthorizationRequest, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2EnsureRequestObjectWithoutState.java` | makeCreateAuthorizationRequestSteps, AbstractFAPI2SPID2EnsureRequestObjectWithoutState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ExpectingAuthorizationEndpointPlaceholderOrCallback.java` | performNormalRedirect, AbstractFAPI2SPID2ExpectingAuthorizationEndpointPlaceholderOrCallback, performRedirect |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2ServerTestModule.java` | createDpopForResourceEndpointSteps, brazilPayments, UpdateResourceRequestSteps, makeCreateAuthorizationRequestSteps, isOpenId, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2AustraliaConnectIdTestClaimsParameterIdTokenIdentityClaims.java` | makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2CheckDpopProofNbfExp.java` | setupCreateDpopForEndpointSteps, FAPI2SPID2CheckDpopProofNbfExp |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2DpopNegativeTests.java` | shouldFail, callResourceEndpointSteps, shouldFail, forceBearer, FAPI2SPID2DpopNegativeTests, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureAuthorizationRequestWithoutStateSuccess.java` | FAPI2SPID2EnsureAuthorizationRequestWithoutStateSuccess, performRedirect |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentNonceInsideAndOutsideRequestObject.java` | FAPI2SPID2EnsureDifferentNonceInsideAndOutsideRequestObject, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDifferentStateInsideAndOutsideRequestObject.java` | FAPI2SPID2EnsureDifferentStateInsideAndOutsideRequestObject, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDpopAuthCodeBindingSuccess.java` | makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDpopProofWithIat10SecondsAfterSucceeds.java` | setupCreateDpopForEndpointSteps, baseUrl, FAPI2SPID2EnsureDpopProofWithIat10SecondsAfterSucceeds, config, onConfigure |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureDpopProofWithIat10SecondsBeforeSucceeds.java` | config, setupCreateDpopForEndpointSteps, onConfigure, FAPI2SPID2EnsureDpopProofWithIat10SecondsBeforeSucceeds, baseUrl |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureExpiredRequestObjectFails.java` | config, FAPI2SPID2EnsureExpiredRequestObjectFails, onConfigure, baseUrl, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureMismatchedDpopJktFails.java` | makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureOtherScopeOrderSucceeds.java` | FAPI2SPID2EnsureOtherScopeOrderSucceeds, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java` | onConfigure, baseUrl, config, FAPI2SPID2EnsureRequestObjectSignatureAlgorithmIsNotNone, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithBadAudFails.java` | FAPI2SPID2EnsureRequestObjectWithBadAudFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithExpOver60Fails.java` | FAPI2SPID2EnsureRequestObjectWithExpOver60Fails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithInvalidSignatureFails.java` | makeCreateAuthorizationRequestObjectSteps, onConfigure, FAPI2SPID2EnsureRequestObjectWithInvalidSignatureFails, config, baseUrl |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbf8SecondsInTheFutureIsAccepted.java` | FAPI2SPID2EnsureRequestObjectWithNbf8SecondsInTheFutureIsAccepted, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithNbfOver60Fails.java` | FAPI2SPID2EnsureRequestObjectWithNbfOver60Fails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutExpFails.java` | FAPI2SPID2EnsureRequestObjectWithoutExpFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutNbfFails.java` | FAPI2SPID2EnsureRequestObjectWithoutNbfFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureRequestObjectWithoutRedirectUriFails.java` | performParAuthorizationRequestFlow, FAPI2SPID2EnsureRequestObjectWithoutRedirectUriFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureResponseTypeCodeIdTokenFails.java` | makeCreateAuthorizationRequestSteps, FAPI2SPID2EnsureResponseTypeCodeIdTokenFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureServerAcceptsRequestObjectWithMultipleAud.java` | makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopJkt.java` | makeCreateAuthorizationRequestSteps, FAPI2SPID2EnsureTokenEndpointFailsWithMismatchedDpopJkt |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureUnsignedAuthorizationRequestWithoutUsingParFails.java` | FAPI2SPID2EnsureUnsignedAuthorizationRequestWithoutUsingParFails, performAuthorizationFlow, createAuthorizationRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARArrayAsAudienceForJWTClientAssertion.java` | addClientAuthenticationToPAREndpointRequest, FAPI2SPID2PARArrayAsAudienceForJWTClientAssertion, addClientAuthenticationToTokenEndpointRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREndpointAsAudienceForJWTClientAssertion.java` | addClientAuthenticationToPAREndpointRequest, FAPI2SPID2PAREndpointAsAudienceForJWTClientAssertion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PAREnsurePlainPKCERejected.java` | makeCreateAuthorizationRequestSteps, FAPI2SPID2PAREnsurePlainPKCERejected |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARIncorrectPKCECodeVerifierRejected.java` | addPkceCodeVerifier |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARRejectRequestUriInParAuthorizationRequest.java` | makeCreateAuthorizationRequestObjectSteps, FAPI2SPID2PARRejectRequestUriInParAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2PARTokenEndpointAsAudienceForJWTClientAssertion.java` | addClientAuthenticationToPAREndpointRequest, FAPI2SPID2PARTokenEndpointAsAudienceForJWTClientAssertion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2StateOnlyOutsideRequestObjectNotUsed.java` | FAPI2SPID2StateOnlyOutsideRequestObjectNotUsed, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestClaimsParameterIdentityClaims.java` | makeCreateAuthorizationRequestSteps, isClaimsParameterSupported, FAPI2SPID2TestClaimsParameterIdentityClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2EnsureRequestObjectWithoutState.java` | AbstractFAPIRWID2EnsureRequestObjectWithoutState, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIRWID2ExpectingAuthorizationEndpointPlaceholderOrCallback.java` | performNormalRedirect, performRedirect, AbstractFAPIRWID2ExpectingAuthorizationEndpointPlaceholderOrCallback |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutRequestObjectFails.java` | createAuthorizationRequestObject, FAPIRWID2EnsureAuthorizationRequestWithoutRequestObjectFails, performAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureAuthorizationRequestWithoutStateSuccess.java` | FAPIRWID2EnsureAuthorizationRequestWithoutStateSuccess, performRedirect |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureDifferentNonceInsideAndOutsideRequestObject.java` | FAPIRWID2EnsureDifferentNonceInsideAndOutsideRequestObject, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureExpiredRequestObjectFails.java` | baseUrl, makeCreateAuthorizationRequestObjectSteps, config, FAPIRWID2EnsureExpiredRequestObjectFails, onConfigure |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureOtherScopeOrderSucceeds.java` | FAPIRWID2EnsureOtherScopeOrderSucceeds, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectSignatureAlgorithmIsNotNone.java` | FAPIRWID2EnsureRequestObjectSignatureAlgorithmIsNotNone, makeCreateAuthorizationRequestObjectSteps, baseUrl, onConfigure, config |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithBadAudFails.java` | makeCreateAuthorizationRequestObjectSteps, FAPIRWID2EnsureRequestObjectWithBadAudFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithInvalidSignatureFails.java` | onConfigure, config, baseUrl, makeCreateAuthorizationRequestObjectSteps, FAPIRWID2EnsureRequestObjectWithInvalidSignatureFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutExpFails.java` | FAPIRWID2EnsureRequestObjectWithoutExpFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutNonceFails.java` | makeCreateAuthorizationRequestSteps, makeCreateAuthorizationRequestObjectSteps, FAPIRWID2EnsureRequestObjectWithoutNonceFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutRedirectUriFails.java` | FAPIRWID2EnsureRequestObjectWithoutRedirectUriFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutScopeFails.java` | makeCreateAuthorizationRequestObjectSteps, FAPIRWID2EnsureRequestObjectWithoutScopeFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureRequestObjectWithoutState.java` | FAPIRWID2EnsureRequestObjectWithoutState, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseModeQuery.java` | FAPIRWID2EnsureResponseModeQuery, makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureResponseTypeCodeFails.java` | FAPIRWID2EnsureResponseTypeCodeFails, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureServerAcceptsRequestObjectWithMultipleAud.java` | makeCreateAuthorizationRequestObjectSteps, FAPIRWID2EnsureServerAcceptsRequestObjectWithMultipleAud |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureValidPKCESucceeds.java` | makeCreateAuthorizationRequestSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARCheckAudienceForJWTClientAssertion.java` | addClientAuthenticationToPAREndpointRequest, FAPIRWID2PARCheckAudienceForJWTClientAssertion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidAudienceInRequestObject.java` | makeCreateAuthorizationRequestObjectSteps, FAPIRWID2PARRejectInvalidAudienceInRequestObject |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectInvalidRedirectUri.java` | FAPIRWID2PARRejectInvalidRedirectUri, makeCreateAuthorizationRequestObjectSteps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2PARRejectRequestUriInParAuthorizationRequest.java` | makeCreateAuthorizationRequestObjectSteps, FAPIRWID2PARRejectRequestUriInParAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsLocales.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPage.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPopup.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRedirectUriInAuthorizationRequest.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestObjectWithRedirectUri.java` | createAuthorizationRedirect |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithUnknownParameterSucceeds.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCLoginHint.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryAdded.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryMismatch.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshTokenRPKeyRotation.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUiLocales.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCEnsureOtherScopeOrderSucceeds.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/AbstractConditionSequence.java` | call, getTestExecutionUnits, sequenceOf, conditionSequenceConstructor, units, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/ConditionSequence.java` | builders, builders, conditionToSkip, skip, ConditionSequence, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/SkippedCondition.java` | SkippedCondition.<init>, message, source, SkippedCondition, source, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/CreateDpopProofSteps.java` | proofType, createResourceEndpointDpopSteps, PAR, createParEndpointDpopSteps, proofType, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/RefreshTokenRequestSteps.java` | secondClient, secondClient, addClientAuthenticationToTokenEndpointRequest, currentClient, secondClient, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java` | builder, conditionSequenceConstructor, call, conditionClass, sequence, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/ConditionCallBuilder.java` | requirement, ConditionCallBuilder.<init>, condition, requirement |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/ConditionSequenceCallBuilder.java` | conditionSequenceClass, getConditionSequenceClass, conditionSequenceConstructor, ConditionSequenceCallBuilder.<init>, getConditionSequenceConstructor, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/TestExecutionUnit.java` | TestExecutionUnit |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ResponseType.java` | isIdToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/AbstractVPID2WalletTest.java` | responseMode, createAuthorizationRedirectStepsSignedRequestUri, responseMode, CreateAuthorizationRequestSteps.<init>, credentialFormat, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletHappyFlowNoState.java` | VPID2WalletHappyFlowNoState, createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletHappyFlowWithStateAndRedirect.java` | createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletInvalidRequestObjectSignature.java` | createAuthorizationRedirectStepsSignedRequestUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletResponseUriNotClientId.java` | createAuthorizationRequestSequence |

## Connected Communities

- **openid/conformance · callAndStopOnFailure · Condition** (38 cross-edges)
- **openid/conformance · evaluate · AddPromptNoneToAuthorizationEndpointRequest** (16 cross-edges)
- **conformance-suite/src · callAndContinueOnFailure** (4 cross-edges)
- **conformance-suite/src · Environment** (3 cross-edges)
- **openid/conformance · callAndStopOnFailure · AddOBIntentIdToIdTokenClaims** (2 cross-edges)
- **openid/conformance · fireTestSkipped** (2 cross-edges)
- **conformance-suite/src · TestModuleHolder.<init>** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-324")
explore(operation:"context", task:"understand openid/conformance · condition", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
