---
name: gortex-conformance-suite-src-variant-init
description: "Work in the conformance-suite/src · Variant.<init> area — 469 symbols across 164 files (83% cohesion)"
---

# conformance-suite/src · Variant.<init>

469 symbols | 164 files | 83% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/CollapsingGsonHttpMessageConverter.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/plan/EKYCWithOIDCCoreTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2MessageSigningID1ClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2MessageSigningID1TestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/brazil/BrazilOBClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1TestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2ClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPI_RW_ID2_TestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/SavedConfigurationService.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractFormPostTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTestExpectingRedirectOrPlaceholder.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCReturnedClaimsServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTestExpectingAuthorizationEndpointPlaceholderOrCallback.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCUserInfoTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLogin.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLoginNonHttps.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLoginTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuseAfter30Seconds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBackchannelRpInitiatedLogoutTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsLocales.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCConfigTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPage.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPopup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDynamicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureClientAssertionWithIssAudSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsurePostRequestSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRedirectUriInAuthorizationRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRegisteredRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestObjectWithRedirectUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithUnknownParameterSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithValidPkceSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceFails.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceSucceedsForCodeFlow.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFormPostBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFormPostHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFormPostImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFrontchannelRpInitiatedLogoutTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenHint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenUnsigned.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCLoginHint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge1.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge10000.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptLogin.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneLoggedIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryAdded.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryMismatch.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryOK.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshTokenRPKeyRotation.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRegistrationJwksUri.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsigned.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCResponseTypeMissing.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogoutTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeAddress.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeAll.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeEmail.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopePhone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeProfile.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerTestClientSecretPost.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCSessionManagementTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUiLocales.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUnsignedRequestObjectSupportedCorrectlyOrRejectedAsUnsupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoGet.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostBody.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostHeader.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCEnsureOtherScopeOrderSucceeds.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTestExpectingNothingInvalidIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientConfigTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientDynamicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientFormPostBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientFormPostHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientFormPostImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientRefreshTokenProfileTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestIdTokenSigAlgNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestIdTokenSignedUsingRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidAtHashInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidAudInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidCHashInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidIdTokenSignatureWithRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidIssuerInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidSubInUserinfoResponse.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestKidAbsentMultipleMatchingKeysInJwks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestKidAbsentSingleJwks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingAtHashInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingAudInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingCHashInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingIatInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingSubInIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestNonce.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestNonceInvalid.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestScopeUserInfoClaims.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryIssuerMismatch.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryOpenIDConfiguration.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotationNative.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientBackChannelLogoutTest.java`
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
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogoutInvalidState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogoutNoState.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestSessionManagement.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientBackChannelLogoutRPBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientBackChannelLogoutRPHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientBackChannelLogoutRPImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientFrontChannelLogoutRPBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientFrontChannelLogoutRPHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientFrontChannelLogoutRPImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientLogoutTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientRPInitiatedLogoutRPBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientRPInitiatedLogoutRPHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientRPInitiatedLogoutRPImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientSessionManagementRPBasicTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientSessionManagementRPHybridTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientSessionManagementRPImplicitTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/plan/TestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/runner/TestRunner.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ResponseMode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ResponseType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ServerMetadata.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantConverters.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantSelection.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantSelectionJsonSerializer.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantService.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2verifier/VPID2VerifierTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletTestPlan.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/config/ConfigurablePlanSurfacingTests.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/CollapsingGsonHttpMessageConverter.java` | prettyPrint, getDbObjectCollapsingGson |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ekyc/plan/EKYCWithOIDCCoreTestPlan.java` | EKYCWithOIDCCoreTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalBrazilDCRTestPlan.java` | FAPI1AdvancedFinalBrazilDCRTestPlan, variant, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalClientTestPlan.java` | variant, certificationProfileName, FAPI1AdvancedFinalClientTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalTestPlan.java` | certificationProfileName, FAPI1AdvancedFinalTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2MessageSigningID1ClientTestPlan.java` | FAPI2MessageSigningID1ClientTestPlan, certificationProfileName, testModules, variant, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2MessageSigningID1TestPlan.java` | variant, certificationProfileName, testModulesWithVariants, testModules, FAPI2MessageSigningID1TestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2BrazilDCRTestPlan.java` | certificationProfileName, variant, FAPI2SPID2BrazilDCRTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2ClientTestPlan.java` | FAPI2SPID2ClientTestPlan, certificationProfileName, testModulesWithVariants, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2TestPlan.java` | variant, FAPI2SPID2TestPlan, testModulesWithVariants, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/brazil/BrazilOBClientTestPlan.java` | certificationProfileName, testModulesWithVariants, BrazilOBClientTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1TestPlan.java` | certificationProfileName, variant, FAPICIBAID1TestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/FAPICIBAClientTestPlan.java` | certificationProfileName, FAPICIBAClientTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2ClientTestPlan.java` | FAPIRWID2ClientTestPlan, variant, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPI_RW_ID2_TestPlan.java` | FAPI_RW_ID2_TestPlan, variant, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/SavedConfigurationService.java` | config, planName, variant, savePlanConfigurationForCurrentUser |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractFormPostTestPlan.java` | changeResponseTypeToFormPost, normal, AbstractFormPostTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTest.java` | createAuthorizationRedirect, AbstractOIDCCRequestObjectServerTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCRequestObjectServerTestExpectingRedirectOrPlaceholder.java` | AbstractOIDCCRequestObjectServerTestExpectingRedirectOrPlaceholder, performAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCReturnedClaimsServerTest.java` | AbstractOIDCCReturnedClaimsServerTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java` | responseType, serverSupportsDiscovery, setupClientSecretPost, profileStaticClientConfiguration, ConfigureStaticClient, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTestExpectingAuthorizationEndpointPlaceholderOrCallback.java` | AbstractOIDCCServerTestExpectingAuthorizationEndpointPlaceholderOrCallback, performAuthorizationFlow |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCUserInfoTest.java` | AbstractOIDCCUserInfoTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLogin.java` | OIDCC3rdPartyInitLogin |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLoginNonHttps.java` | completeClientConfiguration, OIDCC3rdPartyInitLoginNonHttps |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCC3rdPartyInitLoginTestPlan.java` | variant, testModulesWithVariants, certificationProfileName, OIDCC3rdPartyInitLoginTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuse.java` | OIDCCAuthCodeReuse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuseAfter30Seconds.java` | OIDCCAuthCodeReuseAfter30Seconds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBackchannelRpInitiatedLogoutTestPlan.java` | testModulesWithVariants, certificationProfileName, variant, OIDCCBackchannelRpInitiatedLogoutTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCBasicTestPlan.java` | certificationProfileName, OIDCCBasicTestPlan, variant, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsEssential.java` | OIDCCClaimsEssential, skipTestIfScopesNotSupported |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCClaimsLocales.java` | OIDCCClaimsLocales |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCConfigTestPlan.java` | testModulesWithVariants, certificationProfileName, variant, OIDCCConfigTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDiscoveryEndpointVerification.java` | OIDCCDiscoveryEndpointVerification |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPage.java` | OIDCCDisplayPage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDisplayPopup.java` | OIDCCDisplayPopup |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCDynamicTestPlan.java` | OIDCCDynamicTestPlan, testModulesWithVariants, variant, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureClientAssertionWithIssAudSucceeds.java` | OIDCCEnsureClientAssertionWithIssAudSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsurePostRequestSucceeds.java` | startingShutdown, performRedirect, SECONDS_TO_WAIT_FOR_CALLBACK, OIDCCEnsurePostRequestSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRedirectUriInAuthorizationRequest.java` | createDynamicClientRegistrationRequest, OIDCCEnsureRedirectUriInAuthorizationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRegisteredRedirectUri.java` | requestParts, res, path, session, handleHttp, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestObjectWithRedirectUri.java` | onAuthorizationCallbackResponse, OIDCCEnsureRequestObjectWithRedirectUri |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithAcrValuesSucceeds.java` | OIDCCEnsureRequestWithAcrValuesSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithUnknownParameterSucceeds.java` | OIDCCEnsureRequestWithUnknownParameterSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithValidPkceSucceeds.java` | createAuthorizationRequestSequence, OIDCCEnsureRequestWithValidPkceSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceFails.java` | createAuthorizationRequestSequence, OIDCCEnsureRequestWithoutNonceFails |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCEnsureRequestWithoutNonceSucceedsForCodeFlow.java` | OIDCCEnsureRequestWithoutNonceSucceedsForCodeFlow, createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFormPostBasicTestPlan.java` | variant, certificationProfileName, testModulesWithVariants, OIDCCFormPostBasicTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFormPostHybridTestPlan.java` | certificationProfileName, variant, testModulesWithVariants, OIDCCFormPostHybridTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFormPostImplicitTestPlan.java` | variant, OIDCCFormPostImplicitTestPlan, certificationProfileName, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCFrontchannelRpInitiatedLogoutTestPlan.java` | variant, OIDCCFrontchannelRpInitiatedLogoutTestPlan, testModulesWithVariants, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCHybridTestPlan.java` | certificationProfileName, OIDCCHybridTestPlan, variant, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenHint.java` | OIDCCIdTokenHint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenRS256.java` | createDynamicClientRegistrationRequest, OIDCCIdTokenRS256 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenSignature.java` | createDynamicClientRegistrationRequest, OIDCCIdTokenSignature |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCIdTokenUnsigned.java` | OIDCCIdTokenUnsigned, createDynamicClientRegistrationRequest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCImplicitTestPlan.java` | OIDCCImplicitTestPlan, variant, testModulesWithVariants, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCLoginHint.java` | OIDCCLoginHint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge1.java` | OIDCCMaxAge1, cleanup, firstTime, currentClientString |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCMaxAge10000.java` | OIDCCMaxAge10000 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptLogin.java` | cleanup, firstTime, OIDCCPromptLogin, currentClientString |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneLoggedIn.java` | OIDCCPromptNoneLoggedIn |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCPromptNoneNotLoggedIn.java` | OIDCCPromptNoneNotLoggedIn |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryAdded.java` | OIDCCRedirectUriQueryAdded |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryMismatch.java` | OIDCCRedirectUriQueryMismatch |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRedirectUriQueryOK.java` | OIDCCRedirectUriQueryOK |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshToken.java` | OIDCCRefreshToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRefreshTokenRPKeyRotation.java` | res, handleHttp, req, path, OIDCCRefreshTokenRPKeyRotation, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRegistrationJwksUri.java` | session, handleHttp, path, requestParts, req, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsigned.java` | OIDCCRequestUriUnsigned |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported.java` | OIDCCRequestUriUnsignedSupportedCorrectlyOrRejectedAsUnsupported |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCResponseTypeMissing.java` | OIDCCResponseTypeMissing, createAuthorizationRequestSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCRpInitiatedLogoutTestPlan.java` | certificationProfileName, OIDCCRpInitiatedLogoutTestPlan, testModulesWithVariants, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeAddress.java` | skipTestIfScopesNotSupported, OIDCCScopeAddress |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeAll.java` | skipTestIfScopesNotSupported, OIDCCScopeAll |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeEmail.java` | OIDCCScopeEmail, skipTestIfScopesNotSupported |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopePhone.java` | skipTestIfScopesNotSupported, OIDCCScopePhone |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCScopeProfile.java` | OIDCCScopeProfile, skipTestIfScopesNotSupported |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerTest.java` | OIDCCServerTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCServerTestClientSecretPost.java` | OIDCCServerTestClientSecretPost |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCSessionManagementTestPlan.java` | variant, testModulesWithVariants, certificationProfileName, OIDCCSessionManagementTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCTestPlan.java` | testModulesWithVariants, OIDCCTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUiLocales.java` | OIDCCUiLocales |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUnsignedRequestObjectSupportedCorrectlyOrRejectedAsUnsupported.java` | OIDCCUnsignedRequestObjectSupportedCorrectlyOrRejectedAsUnsupported |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoGet.java` | OIDCCUserInfoGet |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostBody.java` | OIDCCUserInfoPostBody |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostHeader.java` | OIDCCUserInfoPostHeader |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCCUserInfoRS256.java` | OIDCCUserInfoRS256 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/OIDCEnsureOtherScopeOrderSucceeds.java` | OIDCEnsureOtherScopeOrderSucceeds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/AbstractOIDCCClientTestExpectingNothingInvalidIdToken.java` | handleUserinfoEndpointRequest, handleAuthorizationEndpointRequest, isInvalidSignature, authorizationCodeGrantType, getAuthorizationCodeGrantTypeErrorMessage, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClient3rdPartyInitiatedLoginTestPlan.java` | certificationProfileName, OIDCCClient3rdPartyInitiatedLoginTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientBasicTestPlan.java` | variant, certificationProfileName, testModulesWithVariants, OIDCCClientBasicTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientConfigTestPlan.java` | testModulesWithVariants, certificationProfileName, variant, OIDCCClientConfigTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientDynamicTestPlan.java` | variant, OIDCCClientDynamicTestPlan, certificationProfileName, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientFormPostBasicTestPlan.java` | variant, certificationProfileName, OIDCCClientFormPostBasicTestPlan, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientFormPostHybridTestPlan.java` | certificationProfileName, testModulesWithVariants, OIDCCClientFormPostHybridTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientFormPostImplicitTestPlan.java` | variant, OIDCCClientFormPostImplicitTestPlan, certificationProfileName, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientHybridTestPlan.java` | certificationProfileName, variant, OIDCCClientHybridTestPlan, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientImplicitTestPlan.java` | variant, certificationProfileName, testModulesWithVariants, OIDCCClientImplicitTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientRefreshTokenProfileTestPlan.java` | OIDCCClientRefreshTokenProfileTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTest.java` | OIDCCClientTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestIdTokenSigAlgNone.java` | getAdditionalClientRegistrationSteps, authorizationCodeGrantType, OIDCCClientTestIdTokenSigAlgNone, requestId |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestIdTokenSignedUsingRS256.java` | getAdditionalClientRegistrationSteps, OIDCCClientTestIdTokenSignedUsingRS256 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidAtHashInIdToken.java` | OIDCCClientTestInvalidAtHashInIdToken, getAuthorizationCodeGrantTypeErrorMessage, getHandleUserinfoEndpointRequestErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidAudInIdToken.java` | OIDCCClientTestInvalidAudInIdToken, getAuthorizationCodeGrantTypeErrorMessage, getHandleUserinfoEndpointRequestErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidCHashInIdToken.java` | getHandleUserinfoEndpointRequestErrorMessage, OIDCCClientTestInvalidCHashInIdToken, getAuthorizationCodeGrantTypeErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidIdTokenSignatureWithRS256.java` | isInvalidSignature, OIDCCClientTestInvalidIdTokenSignatureWithRS256, getAuthorizationCodeGrantTypeErrorMessage, getAdditionalClientRegistrationSteps, getHandleUserinfoEndpointRequestErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidIssuerInIdToken.java` | getHandleUserinfoEndpointRequestErrorMessage, OIDCCClientTestInvalidIssuerInIdToken, getAuthorizationCodeGrantTypeErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestInvalidSubInUserinfoResponse.java` | OIDCCClientTestInvalidSubInUserinfoResponse |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestKidAbsentMultipleMatchingKeysInJwks.java` | OIDCCClientTestKidAbsentMultipleMatchingKeysInJwks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestKidAbsentSingleJwks.java` | OIDCCClientTestKidAbsentSingleJwks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingAtHashInIdToken.java` | getAuthorizationCodeGrantTypeErrorMessage, addAtHashToIdToken, getHandleUserinfoEndpointRequestErrorMessage, OIDCCClientTestMissingAtHashInIdToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingAudInIdToken.java` | OIDCCClientTestMissingAudInIdToken, getAuthorizationCodeGrantTypeErrorMessage, getHandleUserinfoEndpointRequestErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingCHashInIdToken.java` | OIDCCClientTestMissingCHashInIdToken, getAuthorizationCodeGrantTypeErrorMessage, getHandleUserinfoEndpointRequestErrorMessage, addCHashToIdToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingIatInIdToken.java` | getHandleUserinfoEndpointRequestErrorMessage, OIDCCClientTestMissingIatInIdToken, generateIdTokenClaims, getAuthorizationCodeGrantTypeErrorMessage |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestMissingSubInIdToken.java` | OIDCCClientTestMissingSubInIdToken, getHandleUserinfoEndpointRequestErrorMessage, getAuthorizationCodeGrantTypeErrorMessage, generateIdTokenClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestNonce.java` | OIDCCClientTestNonce, validateResponseTypeAuthorizationRequestParameter |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestNonceInvalid.java` | getAuthorizationCodeGrantTypeErrorMessage, getHandleUserinfoEndpointRequestErrorMessage, OIDCCClientTestNonceInvalid |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestPlan.java` | OIDCCClientTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/OIDCCClientTestScopeUserInfoClaims.java` | OIDCCClientTestScopeUserInfoClaims |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryIssuerMismatch.java` | OIDCCClientTestDiscoveryIssuerMismatch |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestDiscoveryOpenIDConfiguration.java` | OIDCCClientTestDiscoveryOpenIDConfiguration |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/config/OIDCCClientTestSigningKeyRotationNative.java` | OIDCCClientTestSigningKeyRotationNative, signIdToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/AbstractOIDCCClientBackChannelLogoutTest.java` | AbstractOIDCCClientBackChannelLogoutTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogout.java` | OIDCCClientTestBackChannelLogout |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutAlgNone.java` | OIDCCClientTestBackChannelLogoutAlgNone |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutNoEvent.java` | OIDCCClientTestBackChannelLogoutNoEvent |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWithNonce.java` | OIDCCClientTestBackChannelLogoutWithNonce |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongAlg.java` | OIDCCClientTestBackChannelLogoutWrongAlg |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongAud.java` | OIDCCClientTestBackChannelLogoutWrongAud |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongEvent.java` | OIDCCClientTestBackChannelLogoutWrongEvent |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestBackChannelLogoutWrongIssuer.java` | OIDCCClientTestBackChannelLogoutWrongIssuer |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestFrontChannelLogoutRPInitiated.java` | OIDCCClientTestFrontChannelLogoutRPInitiated |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogout.java` | clientHasBackChannelLogoutUri, clientHasFrontChannelLogoutUri, OIDCCClientTestRPInitLogout |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogoutInvalidState.java` | OIDCCClientTestRPInitLogoutInvalidState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestRPInitLogoutNoState.java` | OIDCCClientTestRPInitLogoutNoState |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/OIDCCClientTestSessionManagement.java` | OIDCCClientTestSessionManagement |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientBackChannelLogoutRPBasicTestPlan.java` | OIDCCClientBackChannelLogoutRPBasicTestPlan, variant, certificationProfileName, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientBackChannelLogoutRPHybridTestPlan.java` | testModulesWithVariants, certificationProfileName, OIDCCClientBackChannelLogoutRPHybridTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientBackChannelLogoutRPImplicitTestPlan.java` | testModulesWithVariants, certificationProfileName, variant, OIDCCClientBackChannelLogoutRPImplicitTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientFrontChannelLogoutRPBasicTestPlan.java` | certificationProfileName, testModulesWithVariants, variant, OIDCCClientFrontChannelLogoutRPBasicTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientFrontChannelLogoutRPHybridTestPlan.java` | OIDCCClientFrontChannelLogoutRPHybridTestPlan, variant, testModulesWithVariants, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientFrontChannelLogoutRPImplicitTestPlan.java` | OIDCCClientFrontChannelLogoutRPImplicitTestPlan, variant, testModulesWithVariants, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientLogoutTestPlan.java` | OIDCCClientLogoutTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientRPInitiatedLogoutRPBasicTestPlan.java` | testModulesWithVariants, variant, OIDCCClientRPInitiatedLogoutRPBasicTestPlan, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientRPInitiatedLogoutRPHybridTestPlan.java` | testModulesWithVariants, certificationProfileName, OIDCCClientRPInitiatedLogoutRPHybridTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientRPInitiatedLogoutRPImplicitTestPlan.java` | OIDCCClientRPInitiatedLogoutRPImplicitTestPlan, testModulesWithVariants, certificationProfileName, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientSessionManagementRPBasicTestPlan.java` | variant, OIDCCClientSessionManagementRPBasicTestPlan, testModulesWithVariants, certificationProfileName |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientSessionManagementRPHybridTestPlan.java` | certificationProfileName, OIDCCClientSessionManagementRPHybridTestPlan, variant, testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/client/logout/plan/OIDCCClientSessionManagementRPImplicitTestPlan.java` | certificationProfileName, testModulesWithVariants, OIDCCClientSessionManagementRPImplicitTestPlan, variant |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/OpenIDFederationTestPlan.java` | certificationProfileName, variant, OpenIDFederationTestPlan |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/plan/TestPlan.java` | testModules, variant, ModuleListEntry.<init>, Variant.<init>, key, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/runner/TestRunner.java` | variantFromApi |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCRegisterClientWithIdTokenSignedResponseAlgRS256.java` | OIDCCRegisterClientWithIdTokenSignedResponseAlgRS256 |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ResponseMode.java` | ResponseMode.<init>, FORM_POST, modeValue, ResponseMode, DEFAULT, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ResponseType.java` | types, ResponseType, CODE, CODE_ID_TOKEN, ResponseType.<init>, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/ServerMetadata.java` | ServerMetadata, STATIC, DISCOVERY |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantConverters.java` | source, convert |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantSelection.java` | VariantSelection.<init>, toString, legacyVariant, isLegacyVariant, LEGACY_VARIANT_NAME, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantSelectionJsonSerializer.java` | typeOfSrc, src, VariantSelectionJsonSerializer, context, serialize |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantService.java` | TestPlanHolder, parametersByName, info, variantSelection, planClass, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2verifier/VPID2VerifierTestPlan.java` | testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/vpid2wallet/VPID2WalletTestPlan.java` | testModulesWithVariants |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/config/ConfigurablePlanSurfacingTests.java` | variantService, byDefaultAllTestPlansAreReturned, canConfigureMiltipleProfiles, testPlans, onlyDesiredPlansAreSurfaced, ... |

## Connected Communities

- **openid/conformance · callAndStopOnFailure · Condition** (28 cross-edges)
- **conformance-suite/src · callAndContinueOnFailure** (2 cross-edges)
- **openid/conformance · fireTestSkipped** (1 cross-edges)
- **openid/conformance · evaluate · AddPromptNoneToAuthorizationEndpointRequest** (1 cross-edges)
- **conformance-suite/src · TestModuleHolder.<init>** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-301")
explore(operation:"context", task:"understand conformance-suite/src · Variant.<init>", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
