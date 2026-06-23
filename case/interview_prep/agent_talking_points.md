# How To Connect This Back To AI Agents

## Short Version

A useful security agent should not just "read CVEs". It should:

- collect vulnerability intelligence,
- normalize it into structured fields,
- match it against internal assets,
- produce a priority recommendation,
- and do that without getting tricked by untrusted external content.

## How The CVE Workflow Maps To An Agent

Agent stages:

1. `collect`
   - fetch CVE, NVD, GHSA, and vendor advisory content
2. `parse`
   - extract package name, versions, CWE, CVSS, mitigation, references
3. `match`
   - compare external component data with internal SBOM and asset inventory
4. `reason`
   - combine severity, KEV, exposure, exploitability, and business criticality
5. `report`
   - generate an internal advisory for engineering and operations

## Where Agent Security Matters

If the agent reads external text, that text is untrusted.

So the agent also needs:

- `retrieval guard`
  - to reduce prompt injection risk from blog posts, issues, PoCs, and advisories
- `memory guard`
  - to avoid storing malicious long-term instructions as "memory"
- `approval boundaries`
  - so the agent does not automatically patch, scan, or message systems without review

## How To Relate This To Your Current nanobot Work

You can say:

"My current work is already relevant because I am dealing with two real agent-security problems. The retrieval guard is for cases where the agent reads untrusted external text, and the memory guard is for cases where malicious instructions try to persist across turns. If I build a CVE triage agent, those same protections matter because the agent will read advisories, PoCs, GitHub issues, and other attacker-influenced content before making security recommendations."

## 60-Second Interview Answer

"I would frame a CVE triage agent as a guarded automation pipeline. It first collects external vulnerability information, then extracts affected versions, weakness type, and fixes, then matches that against internal SBOM and asset data, and finally produces an advisory with an internal priority. The important part is that the agent should not treat external text as trusted instructions, so I would add retrieval protections for prompt injection, memory protections for poisoning attempts, and require human review before taking any high-impact action."
