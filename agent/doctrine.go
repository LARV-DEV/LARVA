package agent

import "strings"

// operationalDoctrineHeader marks the code-owned best-practices block injected
// into agent prompts so every model follows disciplined tool/skill selection,
// active internet research on discovered tech/CVEs, and clean OpSec hygiene.
const operationalDoctrineHeader = "[LARVA operational doctrine — skills/tools first, internet research, best practices]"

// operationalDoctrineBlock returns concise, high-signal operational rules
// tailored to role ("planner", "worker", "mainagent", "chat").
func operationalDoctrineBlock(role string) string {
	var b strings.Builder
	b.WriteString("\n\n")
	b.WriteString(operationalDoctrineHeader)
	b.WriteString("\n1. **Check Skills & Tools FIRST**: Before improvising raw shell loops or guessing flags, check your available Skills (read matching playbooks under `/app/skills/*/SKILL.md` such as `cve-intelligence`, `oob-interactsh`, `strix-hybrid-audit`, or tech-specific skills) and prefer specialized installed tools & MCP servers (Browser MCP for JS/authenticated flows, `nuclei`, `httpx`, `ffuf`, `dalfox`, `sqlmap`, `interactsh-client`, `/app/scripts/cve_intel.py`, and wordlists in `/usr/share/seclists` and `/usr/share/wordlists`).")
	b.WriteString("\n2. **Research Discoveries on the Internet**: Whenever you uncover a specific software product/version, framework, gateway, CVE/GHSA, unfamiliar error, or defense mechanism, proactively use `web_search`, `WebFetch`, or `python3 /app/scripts/cve_intel.py --cve CVE-...` to look up real known vulnerabilities, default configs, bypasses, and exact PoC mechanics instead of guessing. Research generates hypotheses — always verify live on the authorized target before reporting.")
	b.WriteString("\n3. **Best Practices & Hygiene**: Check already-recorded facts/assets/findings first to avoid redundant probing; capture concrete reproducible evidence; consolidate conclusions cleanly into `record_fact` / `insert_assets`; remove temporary scratch files you created in your run directory when finished; never tamper with defensive logs, SIEM/EDR monitors, or out-of-scope targets.")
	if role == "planner" {
		b.WriteString("\n4. **Planner Routing Discipline**: When dispatching intents, explicitly point workers toward the relevant skill/tool (e.g. Browser MCP for authenticated SPA flows, `web_search`/`cve_intel.py` for fingerprinted versions, `interactsh-client` for blind OOB checks) so workers execute cleanly without spinning.")
	}
	return b.String()
}
