# Investigation queries

These are read-only hunts. Start with the [field population check](../operations/13-field-coverage.kql). Query one resource tenant at a time. An empty result needs review of ingestion, field availability and the selected time range.

| KQL | Platform and lookback | Investigative question | Follow-up |
|---|---|---|---|
| [Role claim](01-new-role-claim.kql) | Sentinel, 14 days | Did a previously observed user make a successful write with a tenant-wide role claim absent from their baseline? | Validate role ID, activation window and PIM approval. The claim alone cannot prove the role was exercised. |
| [Provider or beta](02-provider-or-beta.kql) | Sentinel, 14 days | Did an established client change identity provider or start using the beta API? | Require 100 prior requests across five active days. Check partner onboarding and release history. |
| [Conditional Access](03-conditional-access-context.kql) | Sentinel, 7 days | Did Graph and a delegated sign-in record different explicit outcomes for the same token, user and client? | Compare CA policy details, timing and token lifetime before drawing conclusions. |
| [Client request trace](04-client-request-trace.kql) | Sentinel, 1 day | Did a client reuse a supplied ID across operations, and how often did the two token fields agree? | Inspect throttling, retries and sample request IDs. A client-selected value cannot establish identity. |
| [Duration anomaly](05-duration-anomaly.kql) | Sentinel, 7 days | Did the recent P95 exceed one second and triple for an app, verb and API version? | Check 429s, 5xx errors and service health. Adjust 500 historical and 50 current requests for sparse clients. |
| [Workload token](06-defender-workload-token.kql) | Defender XDR, 7 days | Can a successful service principal or managed identity sign-in explain an exact Graph token? | Check both application and service principal IDs. Coverage depends on the Defender data sources. |

The first five queries run in Log Analytics with the Graph table. The third also requires an Entra user sign-in table. Run the sixth in Defender advanced hunting. These queries are separate from the 100 scheduled analytics rules.
