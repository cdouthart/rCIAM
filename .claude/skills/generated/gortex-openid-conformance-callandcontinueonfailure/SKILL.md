---
name: gortex-openid-conformance-callandcontinueonfailure
description: "Work in the openid/conformance · callAndContinueOnFailure area — 231 symbols across 61 files (62% cohesion)"
---

# openid/conformance · callAndContinueOnFailure

231 symbols | 61 files | 62% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckPkceCodeVerifier.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureClientAssertionSignatureAlgorithmMatchesRegistered.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureClientAssertionTypeIsJwt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ExtractClientAssertion.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateDpopProofIat.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateDpopProofNbf.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateDpopProofSignature.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAcrClaimSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointClaimsParameterSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointGrantTypesSupportedContainsAuthorizationCode.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointScopesSupportedContainsOpenId.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointUserinfoEndpoint.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckJwksUriIsHostedOnOpenBankingDirectory.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureDpopProofJtiNotAlreadyUsed.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePkceCodeVerifierNotUsed.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsMTLS.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsPrivateKeyJwt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointAcrValuesSupportedShould.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilOpenBankingCheckDiscEndpointAcrValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIOBCheckDiscEndpointClaimsSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIOBCheckDiscEndpointGrantTypesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIOBCheckDiscEndpointScopesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureMTLSHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalRefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2RefreshToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBABrazilDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/BackchannelValidateClientAuthenticationWithMTLS.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/BackchannelValidateClientAuthenticationWithPrivateKeyJWT.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/VerifyClientNotificationToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/VerifyPostedFormData.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIDiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2DiscoveryEndpointVerification.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureMTLSHolderOfKeyRequired.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateEntityStatementResponseSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationResponseSignatureSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFetchResponseSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateListResponseSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateResolveResponseSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/AbstractConditionSequence.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithClientSecretBasic.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithClientSecretJWT.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithClientSecretPost.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/PerformDpopProofParRequestChecks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/PerformDpopProofResourceRequestChecks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/PerformDpopProofTokenRequestChecks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/ValidateClientAuthenticationWithPrivateKeyJWT.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddMTLSClientAuthenticationToBackchannelRequest.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingBrazilAuthorizationEndpointSetup.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/PerformStandardIdTokenChecks.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/SupportMTLSEndpointAliases.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/ValidateOpenBankingUkIdToken.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/CheckPkceCodeVerifier.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureClientAssertionSignatureAlgorithmMatchesRegistered.java` | EnsureClientAssertionSignatureAlgorithmMatchesRegistered |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/EnsureClientAssertionTypeIsJwt.java` | EnsureClientAssertionTypeIsJwt |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ExtractClientAssertion.java` | ExtractClientAssertion |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateDpopProofIat.java` | ValidateDpopProofIat, timeSkewMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateDpopProofNbf.java` | ValidateDpopProofNbf, timeSkewMillis |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/as/ValidateDpopProofSignature.java` | ValidateDpopProofSignature |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAcrClaimSupported.java` | environmentVariable, minimumMatchesRequired, CheckDiscEndpointAcrClaimSupported, errorMessageNotEnough, SET_VALUES |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointClaimsParameterSupported.java` | environmentVariable, defaultValue, CheckDiscEndpointClaimsParameterSupported, requiredValue |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointGrantTypesSupportedContainsAuthorizationCode.java` | discoveryKey, CheckDiscEndpointGrantTypesSupportedContainsAuthorizationCode, minimumMatchesRequired, EXPECTED_VALUE, errorMessageNotEnough |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointScopesSupportedContainsOpenId.java` | errorMessageNotEnough, minimumMatchesRequired, CheckDiscEndpointScopesSupportedContainsOpenId, environmentVariable, EXPECTED_VALUE |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointUserinfoEndpoint.java` | environmentVariable, CheckDiscEndpointUserinfoEndpoint |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckJwksUriIsHostedOnOpenBankingDirectory.java` | CheckJwksUriIsHostedOnOpenBankingDirectory, requiredHostname |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureDpopProofJtiNotAlreadyUsed.java` | EnsureDpopProofJtiNotAlreadyUsed, CACHE_SIZE, jtiCache |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsurePkceCodeVerifierNotUsed.java` | EnsurePkceCodeVerifierNotUsed, CACHE_SIZE, cachedCodes |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsMTLS.java` | MTLS_AUTH_METHODS, EnsureServerConfigurationSupportsMTLS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsPrivateKeyJwt.java` | EnsureServerConfigurationSupportsPrivateKeyJwt, PRIVATEKEY_JWT_AUTH_METHOD |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointAcrValuesSupportedShould.java` | errorMessageNotEnough, FAPIBrazilCheckDiscEndpointAcrValuesSupportedShould, SET_VALUES, minimumMatchesRequired, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilOpenBankingCheckDiscEndpointAcrValuesSupported.java` | SET_VALUES, environmentVariable, errorMessageNotEnough, FAPIBrazilOpenBankingCheckDiscEndpointAcrValuesSupported, minimumMatchesRequired |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIOBCheckDiscEndpointClaimsSupported.java` | minimumMatchesRequired, FAPIOBCheckDiscEndpointClaimsSupported, SET_VALUES, errorMessageNotEnough, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIOBCheckDiscEndpointGrantTypesSupported.java` | environmentVariable, SET_VALUES, FAPIOBCheckDiscEndpointGrantTypesSupported, minimumMatchesRequired, errorMessageNotEnough |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIOBCheckDiscEndpointScopesSupported.java` | minimumMatchesRequired, errorMessageNotEnough, FAPIOBCheckDiscEndpointScopesSupported, environmentVariable, SET_VALUES |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/AbstractFAPI1AdvancedFinalDiscoveryEndpointVerification.java` | evaluate, PrivateKeyJWTChecks, MtlsChecks, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalDiscoveryEndpointVerification.java` | checkACR, evaluate, OpenBankingUkDiscoveryEndpointChecks, OpenDataBrazilDiscoveryEndpointChecks, checkACR, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalEnsureMTLSHolderOfKeyRequired.java` | evaluate, evaluate, ValidateTokenEndpointResponseWithPrivateKeyAndMTLSHolderOfKey, ValidateTokenEndpointResponseWithMTLS |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi1advancedfinal/FAPI1AdvancedFinalRefreshToken.java` | evaluate, ValidateTokenEndpointResponseWithMTLS, ValidateTokenEndpointResponseWithPrivateKeyAndMTLSHolderOfKey, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/AbstractFAPI2SPID2DiscoveryEndpointVerification.java` | evaluate, PrivateKeyJWTChecks, evaluate, MtlsChecks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2DiscoveryEndpointVerification.java` | ConnectIdAuDiscoveryEndpointChecks, PlainFAPIDiscoveryEndpointChecks, evaluate, OidcDiscoveryEndpointChecks, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2EnsureHolderOfKeyRequired.java` | evaluate, evaluate, ValidateTokenEndpointResponseWithPrivateKeyAndMTLSHolderOfKey, ValidateTokenEndpointResponseWithDpop, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapi2spid2/FAPI2SPID2RefreshToken.java` | evaluate, ValidateTokenEndpointResponseWithPrivateKeyAndMTLSHolderOfKey, ValidateTokenEndpointResponseWithMTLS, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/AbstractFAPICIBAID1.java` | PrivateKeyJwtRegistration, MtlsRegistration, PlainFapiProfileIdTokenValidationSteps, OpenBankingBrazilProfileIdTokenValidationSteps, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBABrazilDiscoveryEndpointVerification.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/FAPICIBAID1DiscoveryEndpointVerification.java` | PingChecks, evaluate, evaluate, PollChecks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/BackchannelValidateClientAuthenticationWithMTLS.java` | BackchannelValidateClientAuthenticationWithMTLS, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/BackchannelValidateClientAuthenticationWithPrivateKeyJWT.java` | BackchannelValidateClientAuthenticationWithPrivateKeyJWT, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/VerifyClientNotificationToken.java` | evaluate, VerifyClientNotificationToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapiciba/rp/VerifyPostedFormData.java` | VerifyPostedFormData, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/AbstractFAPIDiscoveryEndpointVerification.java` | evaluate, MtlsChecks, PrivateKeyJWTChecks, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2DiscoveryEndpointVerification.java` | evaluate, evaluate, OpenBankingUkDiscoveryEndpointChecks, PlainFAPIDiscoveryEndpointChecks |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/fapirwid2/FAPIRWID2EnsureMTLSHolderOfKeyRequired.java` | evaluate, ValidateTokenEndpointResponseWithMTLS, ValidateTokenEndpointResponseWithPrivateKeyAndMTLSHolderOfKey, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/AbstractOIDCCServerTest.java` | secondClient, ConfigureClientForMtls.<init>, ConfigureClientForPrivateKeyJwt, setupMtls, serverSupportsDiscovery, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateEntityStatementResponseSequence.java` | evaluate, ValidateEntityStatementResponseSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFederationResponseSignatureSequence.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateFetchResponseSequence.java` | evaluate, ValidateFetchResponseSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateListResponseSequence.java` | evaluate, ValidateListResponseSequence |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/openid/federation/ValidateResolveResponseSequence.java` | ValidateResolveResponseSequence, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/AbstractConditionSequence.java` | builders, skips, AbstractConditionSequence, builders, message, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithClientSecretBasic.java` | OIDCCValidateClientAuthenticationWithClientSecretBasic, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithClientSecretJWT.java` | OIDCCValidateClientAuthenticationWithClientSecretJWT, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithClientSecretPost.java` | OIDCCValidateClientAuthenticationWithClientSecretPost, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/OIDCCValidateClientAuthenticationWithNone.java` | evaluate, OIDCCValidateClientAuthenticationWithNone |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/PerformDpopProofParRequestChecks.java` | PerformDpopProofParRequestChecks, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/PerformDpopProofResourceRequestChecks.java` | PerformDpopProofResourceRequestChecks, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/PerformDpopProofTokenRequestChecks.java` | PerformDpopProofTokenRequestChecks, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/as/ValidateClientAuthenticationWithPrivateKeyJWT.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/AddMTLSClientAuthenticationToBackchannelRequest.java` | AddMTLSClientAuthenticationToBackchannelRequest, evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/OpenBankingBrazilAuthorizationEndpointSetup.java` | evaluate, OpenBankingBrazilAuthorizationEndpointSetup |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/PerformStandardIdTokenChecks.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/SupportMTLSEndpointAliases.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/sequence/client/ValidateOpenBankingUkIdToken.java` | evaluate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/AbstractTestModule.java` | AbstractConditionSequence$anon@504 |

## Connected Communities

- **openid/conformance · evaluate · AddPromptNoneToAuthorizationEndpointRequest** (8 cross-edges)
- **openid/conformance · callAndStopOnFailure · AddOBIntentIdToIdTokenClaims** (8 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-316")
explore(operation:"context", task:"understand openid/conformance · callAndContinueOnFailure", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
