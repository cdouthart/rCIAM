---
name: gortex-condition-client-validate-abstractvalidatejsonarray
description: "Work in the condition/client · validate · AbstractValidateJsonArray area — 303 symbols across 48 files (75% cohesion)"
---

# condition/client · validate · AbstractValidateJsonArray

303 symbols | 48 files | 75% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractValidateJsonArray.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractValidateResponseTypesArray.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AustraliaConnectIdCheckClaimsSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckBackchannelTokenDeliveryPingModeSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckBackchannelTokenDeliveryPollModeSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAuthorizationRequestTypesSupportedContainsTestType.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointBackchannelAuthenticationRequestSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointIdTokenSigningAlgValuesSupportedContainsPS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointIdTokenSigningAlgValuesSupportedContainsPS256OrES256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestObjectSigningAlgValuesSupportedContainsPS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestObjectSigningAlgValuesSupportedContainsRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestObjectSigningAlgValuesSupportedIncludesRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointResponseModesSupportedContainsJwt.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointResponseTypeCodeSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointSubjectTypesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointSubjectTypesSupportedContainsOnlyPairwise.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointSubjectTypesSupportedContainsPublic.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointTokenEndpointAuthMethodsSupportedContainsPrivateKeyOrTlsClient.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointTokenEndpointAuthSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointUserinfoSigningAlgValuesSupportedContainsRS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsClientAuthNone.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsClientSecretBasic.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsClientSecretPost.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsCodeChallengeMethodS256.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointIdTokenSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointRequestObjectSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointTokenEndpointAuthSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointUserinfoSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDpopSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIAuCdrCheckDiscEndpointClaimsSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointCpfOrCnpjClaimSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointScopesSupportedForNonPayments.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointScopesSupportedForPayments.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilOpenInsuranceCheckDiscEndpointAcrValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilOpinCheckDiscEndpointAcrValuesSupportedShould.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICIBACheckDiscEndpointGrantTypesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointRequestObjectEncryptionAlgValuesSupportedContainsRsaOaep.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointRequestObjectEncryptionEncValuesSupportedContainsA256gcm.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointRequestObjectSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointUserinfoSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIRWCheckDiscEndpointClaimsSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIRWCheckDiscEndpointResponseTypesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointClaimsSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointGrantTypesSupportedDynamic.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointResponseTypesSupported.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointResponseTypesSupportedDynamic.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointUserinfoSigningAlgValuesSupported.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractValidateJsonArray.java` | validate, e1, errorMessageNotEnough, countMatchingElements, minimumMatchesRequired, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AbstractValidateResponseTypesArray.java` | e1, AbstractValidateResponseTypesArray, e2, elementsEqual |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/AustraliaConnectIdCheckClaimsSupported.java` | minimumMatchesRequired, evaluate, ConnectIdMandatoryToSupportClaims, environmentVariable, AustraliaConnectIdCheckClaimsSupported, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckBackchannelTokenDeliveryPingModeSupported.java` | environmentVariable, pingMode, evaluate, CheckBackchannelTokenDeliveryPingModeSupported, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckBackchannelTokenDeliveryPollModeSupported.java` | evaluate, pollMode, environmentVariable, errorMessageNotEnough, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointAuthorizationRequestTypesSupportedContainsTestType.java` | errorMessageNotEnough, CheckDiscEndpointAuthorizationRequestTypesSupportedContainsTestType, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointBackchannelAuthenticationRequestSigningAlgValuesSupported.java` | env, environmentVariable, SET_VALUES, evaluate, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointIdTokenSigningAlgValuesSupportedContainsPS256.java` | env, SET_VALUES, environmentVariable, CheckDiscEndpointIdTokenSigningAlgValuesSupportedContainsPS256, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointIdTokenSigningAlgValuesSupportedContainsPS256OrES256.java` | CheckDiscEndpointIdTokenSigningAlgValuesSupportedContainsPS256OrES256, evaluate, SET_VALUES, env, environmentVariable, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestObjectSigningAlgValuesSupportedContainsPS256.java` | env, errorMessageNotEnough, evaluate, CheckDiscEndpointRequestObjectSigningAlgValuesSupportedContainsPS256, SET_VALUES, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestObjectSigningAlgValuesSupportedContainsRS256.java` | CheckDiscEndpointRequestObjectSigningAlgValuesSupportedContainsRS256, ENVIRONMENT_VARIABLE, SET_VALUES, env, ERROR_MESSAGE_NOT_ENOUGH, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointRequestObjectSigningAlgValuesSupportedIncludesRS256.java` | minimumMatchesRequired, env, environmentVariable, evaluate, CheckDiscEndpointRequestObjectSigningAlgValuesSupportedIncludesRS256, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointResponseModesSupportedContainsJwt.java` | environmentVariable, errorMessageNotEnough, env, SET_VALUES, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointResponseTypeCodeSupported.java` | evaluate, env, environmentVariable, errorMessageNotEnough, CheckDiscEndpointResponseTypeCodeSupported, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointSubjectTypesSupported.java` | errorMessageNotEnough, SET_VALUES, environmentVariable, evaluate, CheckDiscEndpointSubjectTypesSupported, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointSubjectTypesSupportedContainsOnlyPairwise.java` | evaluate, minimumMatchesRequired, SET_VALUES, environmentVariable, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointSubjectTypesSupportedContainsPublic.java` | env, minimumMatchesRequired, environmentVariable, evaluate, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointTokenEndpointAuthMethodsSupportedContainsPrivateKeyOrTlsClient.java` | CheckDiscEndpointTokenEndpointAuthMethodsSupportedContainsPrivateKeyOrTlsClient, env, environmentVariable, errorMessageNotEnough, SET_VALUES, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointTokenEndpointAuthSigningAlgValuesSupported.java` | errorMessageNotEnough, CheckDiscEndpointTokenEndpointAuthSigningAlgValuesSupported, environmentVariable, SET_VALUES, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/CheckDiscEndpointUserinfoSigningAlgValuesSupportedContainsRS256.java` | evaluate, environmentVariable, SET_VALUES, CheckDiscEndpointUserinfoSigningAlgValuesSupportedContainsRS256, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsClientAuthNone.java` | EnsureServerConfigurationSupportsClientAuthNone, ERROR_MESSAGE_NOT_ENOUGH, evaluate, EXPECTED_VALUES, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsClientSecretBasic.java` | EnsureServerConfigurationSupportsClientSecretBasic, errorMessageNotEnough, SET_VALUES, environmentVariable |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsClientSecretPost.java` | SET_VALUES, env, ENVIRONMENT_VARIABLE, EnsureServerConfigurationSupportsClientSecretPost, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/EnsureServerConfigurationSupportsCodeChallengeMethodS256.java` | environmentVariable, errorMessageNotEnough, evaluate, SET_VALUES, EnsureServerConfigurationSupportsCodeChallengeMethodS256, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointIdTokenSigningAlgValuesSupported.java` | errorMessageNotEnough, evaluate, FAPI2CheckDiscEndpointIdTokenSigningAlgValuesSupported, environmentVariable, FAPI2_ALLOWED_ALGS, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointRequestObjectSigningAlgValuesSupported.java` | errorMessageNotEnough, evaluate, FAPI2CheckDiscEndpointRequestObjectSigningAlgValuesSupported, environmentVariable, env |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointTokenEndpointAuthSigningAlgValuesSupported.java` | errorMessageNotEnough, evaluate, SET_VALUES, env, environmentVariable, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDiscEndpointUserinfoSigningAlgValuesSupported.java` | environmentVariable, env, evaluate, SET_VALUES, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPI2CheckDpopSigningAlgValuesSupported.java` | environmentVariable, env, SET_VALUES, errorMessageNotEnough, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIAuCdrCheckDiscEndpointClaimsSupported.java` | evaluate, env, SET_VALUES, FAPIAuCdrCheckDiscEndpointClaimsSupported, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointCpfOrCnpjClaimSupported.java` | environmentVariable, env, minimumMatchesRequired, SET_VALUES, FAPIBrazilCheckDiscEndpointCpfOrCnpjClaimSupported, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointScopesSupportedForNonPayments.java` | environmentVariable, errorMessageNotEnough, SET_VALUES, minimumMatchesRequired, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilCheckDiscEndpointScopesSupportedForPayments.java` | evaluate, FAPIBrazilCheckDiscEndpointScopesSupportedForPayments, minimumMatchesRequired, env, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilOpenInsuranceCheckDiscEndpointAcrValuesSupported.java` | SET_VALUES, errorMessageNotEnough, environmentVariable, minimumMatchesRequired, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIBrazilOpinCheckDiscEndpointAcrValuesSupportedShould.java` | environmentVariable, SET_VALUES, minimumMatchesRequired, errorMessageNotEnough, FAPIBrazilOpinCheckDiscEndpointAcrValuesSupportedShould, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICIBACheckDiscEndpointGrantTypesSupported.java` | environmentVariable, FAPICIBACheckDiscEndpointGrantTypesSupported, env, errorMessageNotEnough, evaluate, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointRequestObjectEncryptionAlgValuesSupportedContainsRsaOaep.java` | SET_VALUES, FAPICheckDiscEndpointRequestObjectEncryptionAlgValuesSupportedContainsRsaOaep, env, errorMessageNotEnough, environmentVariable, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointRequestObjectEncryptionEncValuesSupportedContainsA256gcm.java` | evaluate, env, errorMessageNotEnough, SET_VALUES, FAPICheckDiscEndpointRequestObjectEncryptionEncValuesSupportedContainsA256gcm, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointRequestObjectSigningAlgValuesSupported.java` | env, environmentVariable, FAPICheckDiscEndpointRequestObjectSigningAlgValuesSupported, evaluate, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPICheckDiscEndpointUserinfoSigningAlgValuesSupported.java` | environmentVariable, evaluate, env, FAPICheckDiscEndpointUserinfoSigningAlgValuesSupported, errorMessageNotEnough, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIRWCheckDiscEndpointClaimsSupported.java` | errorMessageNotEnough, FAPIRWCheckDiscEndpointClaimsSupported, environmentVariable, evaluate, EXPECTED_VALUE, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/FAPIRWCheckDiscEndpointResponseTypesSupported.java` | errorMessageNotEnough, evaluate, env, environmentVariable, SET_VALUES, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointClaimsSupported.java` | environmentVariable, OIDCCCheckDiscEndpointClaimsSupported, evaluate, errorMessageNotEnough, SET_VALUES, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointGrantTypesSupportedDynamic.java` | OIDCCCheckDiscEndpointGrantTypesSupportedDynamic, errorMessageNotEnough, minimumMatchesRequired, environmentVariable, SET_VALUES |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported.java` | SET_VALUES, environmentVariable, OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported, evaluate, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointResponseTypesSupported.java` | env, evaluate, minimumMatchesRequired, errorMessageNotEnough, OIDCCCheckDiscEndpointResponseTypesSupported, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointResponseTypesSupportedDynamic.java` | OIDCCCheckDiscEndpointResponseTypesSupportedDynamic, minimumMatchesRequired, SET_VALUES, environmentVariable, env, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/condition/client/OIDCCCheckDiscEndpointUserinfoSigningAlgValuesSupported.java` | errorMessageNotEnough, env, evaluate, minimumMatchesRequired, environmentVariable, ... |

## Connected Communities

- **conformance-suite/src · Environment** (6 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-216")
explore(operation:"context", task:"understand condition/client · validate · AbstractValidateJsonArray", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
