# CVE Triage Card: Log4Shell (`CVE-2021-44228`)

## 1. Vulnerability ID

- `CVE-2021-44228`
- Common name: `Log4Shell`

What it is in plain language:

- A remote code execution issue in `log4j-core`.
- If an application logs attacker-controlled input with a vulnerable Log4j version, the attacker may trigger a dangerous JNDI lookup and potentially execute code.

## 2. Affected Objects

Primary affected component:

- `org.apache.logging.log4j:log4j-core`

Official affected version ranges:

- `2.0-beta9` to before `2.3.1`
- `2.4` to before `2.12.2`
- `2.13.0` to before `2.15.0`

Official fixed versions for this CVE:

- `2.3.1` for Java 6
- `2.12.2` for Java 7
- `2.15.0` for Java 8+

Important follow-up nuance:

- `2.15.0` was the initial fix for `CVE-2021-44228`, but later follow-up issues showed that `2.15.0` was not the end of the story.
- In interview answers, it is safer to say that in practice teams later moved to safer follow-up versions such as `2.16.0` and later branches, depending on their Java line and compatibility plan.

## 3. Vulnerability Type

Practical type:

- `Remote Code Execution (RCE)`

How to describe it:

- User-controlled data reaches logging.
- Vulnerable Log4j processes a dangerous lookup.
- The application can be tricked into reaching attacker-controlled infrastructure and loading code.

Typical weakness mapping:

- `CWE-20` Improper Input Validation appears on the NVD record.

Interview-safe explanation:

- The core problem is not "logging is bad".
- The real problem is that untrusted input was allowed to trigger a powerful lookup mechanism.

## 4. Attack Preconditions

An attacker usually needs:

- The target application to use vulnerable `log4j-core`
- Attacker-controlled input to get logged
- The vulnerable lookup behavior to be reachable
- Network conditions that allow the lookup path to work in the target environment

Simple way to say it:

- "The attacker needs a path where their input gets logged by a vulnerable Log4j setup."

## 5. Impact

Main impact:

- `RCE`

Possible business impact:

- Full application compromise
- Lateral movement
- Credential theft
- Data theft
- Service disruption

Why it was treated as severe:

- Remote
- Often low complexity
- No prior authentication required in many real deployments
- Hit a very common library in Java ecosystems

## 6. Fix / Mitigation

What to do first:

- Upgrade to a fixed release line supported by your Java version

Emergency mitigation language you can use:

- Apply vendor-approved updates first
- If immediate upgrade is blocked, remove or disable the risky behavior only as a temporary measure
- Then complete full upgrade as soon as possible

Interview-safe phrasing:

- "My default answer is patch first, temporary mitigation second, and I would not stop at a partial mitigation if an official fixed version exists."

## 7. Internal Impact Scope

This is where triage becomes security engineering instead of trivia.

Questions to ask:

1. Do we use `log4j-core` anywhere?
2. Which exact versions do we use?
3. Is it a direct dependency or transitive dependency?
4. Is it present in production, test, build tooling, or only local dev?
5. Is the vulnerable service internet-facing?
6. Does attacker-controlled input get logged?

How `CPE` helps:

- `CPE` helps standardize which product and version the vulnerability is talking about.
- It is the "external naming side" of the match.

How `SBOM` helps:

- `SBOM` tells us what packages and versions we actually ship.
- It is the "internal inventory side" of the match.

Simple explanation:

- `CPE` tells you "who is affected in theory".
- `SBOM` tells you "what we really have".

Example internal judgment:

- If our payment service ships `log4j-core 2.14.1`, is internet-facing, and logs request headers, then it is a likely hit and should be treated as urgent.
- If an old internal tool has the dependency but is not exposed and is unused, the risk is still real but the response can differ.

## 8. Priority Judgment

Do not use only `CVSS`.

Use these inputs together:

- `CVSS`: theoretical severity
- `KEV`: is it known to be actively exploited
- exposure: internet-facing or not
- asset criticality: payment, auth, admin, analytics, dev-only
- exploit path: is attacker-controlled input actually logged
- compensating controls: are there effective mitigations in place

For Log4Shell, a strong interview answer is:

- "I would start from high or critical by default because the NVD score is 10.0, it was added to KEV, exploitation was widespread, and the library was widely embedded across products. If the affected asset is internet-facing or business-critical, I would treat it as immediate remediation."

## Fast Triage Narrative

If the interviewer asks "how would you analyze one CVE end to end?", you can say:

1. I collect the CVE, NVD, GitHub advisory, and vendor advisory.
2. I extract the affected component, vulnerable versions, fixed versions, and impact type.
3. I identify the weakness category and likely exploit path.
4. I map the affected software using `CPE` or package coordinates.
5. I compare that with our internal `SBOM`, dependency list, and deployed assets.
6. I check whether the vulnerable service is internet-facing and whether the exploit path is reachable.
7. I combine `CVSS`, `KEV`, exposure, and business criticality into an internal priority.
8. I produce an advisory with what is affected, what to patch, and how urgently to act.

## Advisory Skeleton

You can reuse this as a spoken template:

- `Title`: Apache Log4j2 Remote Code Execution (`CVE-2021-44228`)
- `Severity`: Critical
- `Affected component`: `log4j-core`
- `Affected versions`: vulnerable ranges listed above
- `Internal exposure`: list affected services and versions
- `Priority`: `P1` if internet-facing or critical-path
- `Action`: upgrade to the fixed release line immediately
- `Temporary mitigation`: only if patching cannot be completed immediately
- `Owner`: service owner plus security follow-up

## Sources

- NVD: https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- Apache Logging Services security page: https://logging.apache.org/security.html
- GitHub Advisory Database: https://github.com/advisories/GHSA-jfh8-c2jp-5v3q
- CISA KEV Catalog search: https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2021-44228
