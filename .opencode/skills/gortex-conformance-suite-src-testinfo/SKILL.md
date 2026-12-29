---
name: gortex-conformance-suite-src-testinfo
description: "Work in the conformance-suite/src · TestInfo area — 271 symbols across 23 files (79% cohesion)"
---

# conformance-suite/src · TestInfo

271 symbols | 23 files | 79% cohesion

## When to Use

Use this skill when working on files in:
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/certification/CertificationApi.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/export/PlanExportInfo.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/export/TestExportInfo.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/export/TestHelper.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/PublicTestInfo.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/SavedConfigurationApi.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/SavedConfigurationService.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfo.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfoApi.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfoRepository.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfoService.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestPlanApi.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestPlanService.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/logging/LogApi.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/runner/TestRunner.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/runner/TestRunnerSupport.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/DataUtils.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/token/TokenApi.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/token/TokenService.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ui/ServerInfoTemplate.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ui/ServerInfoUIController.java`
- `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantService.java`
- `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/export/HtmlExportRenderer_UnitTest.java`

## Key Files

| File | Symbols |
|------|---------|
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/certification/CertificationApi.java` | ApiResponses, license, moreInfoUrl, conformanceProfile, deploymentVersion, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/export/PlanExportInfo.java` | testId, setPlanInfo, setTestModuleName, baseUrl, planInfo, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/export/TestExportInfo.java` | getExportedBy, setExportedAt, exportedAt, testInfo, testInfo, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/export/TestHelper.java` | getTestVersion, getTestSummary, getTestCreated, getTestDescription |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/PublicTestInfo.java` | variant, owner, started, getVersion, getStarted, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/SavedConfigurationApi.java` | savedConfigurationService, SavedConfigurationApi, getLastConfig, GetMapping |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/SavedConfigurationService.java` | getLastConfigForCurrentUser |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfo.java` | getPublish, getConfig, getId, TestInfo, owner, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfoApi.java` | testInfoService, id, getAllTests, id, testInfos, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfoRepository.java` | findAllByOwner, owner, id, findByIdAndOwner, owner, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestInfoService.java` | id, publish, publishTest |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestPlanApi.java` | getTestPlan, publishTestPlan, id, config, publicOnly, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/info/TestPlanService.java` | getPublicPlan, publishTestPlan, id, id, immutable, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/logging/LogApi.java` | putTestResultToExport, testId, planId, outputStream, id, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/runner/TestRunner.java` | m, getAllRunningTestIds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/runner/TestRunnerSupport.java` | getAllRunningTestIds |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/testmodule/DataUtils.java` | DataUtils |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/token/TokenApi.java` | request, deleteToken, authenticationFacade, getAllTokens, createToken, ... |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/token/TokenService.java` | id, getAllTokens, deleteToken, permanent, createToken |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ui/ServerInfoTemplate.java` | getServerInfo |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/ui/ServerInfoUIController.java` | ServerInfoUIController, getServerInfo, serverInfoTemplate |
| `tests/conformance/.work/conformance-suite/src/main/java/net/openid/conformance/variant/VariantService.java` | name, hidesConfigurationFields, getTestPlan |
| `tests/conformance/.work/conformance-suite/src/test/java/net/openid/conformance/export/HtmlExportRenderer_UnitTest.java` | createHtmlForTestLogs |

## Connected Communities

- **openid/conformance · getPrincipal** (9 cross-edges)
- **conformance-suite/src · Environment** (8 cross-edges)
- **conformance-suite/src · Module** (7 cross-edges)
- **conformance-suite/src · execute** (5 cross-edges)
- **conformance-suite/src · Variant.<init>** (4 cross-edges)
- **conformance-suite/src · TestModuleHolder.<init>** (3 cross-edges)
- **openid/conformance · TestHelper** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-283")
explore(operation:"context", task:"understand conformance-suite/src · TestInfo", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
